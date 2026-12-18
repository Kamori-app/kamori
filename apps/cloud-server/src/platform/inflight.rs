//! Per-session and per-account shares of the process's request and response
//! budgets, so that one session or one account cannot hold all of them.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};

use uuid::Uuid;

/// Why a share was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareRefusal {
    /// The session holds its whole count.
    Session,
    /// The account, all its sessions together, holds its whole count.
    Account,
    /// The account holds its whole byte share.
    AccountBytes,
}

#[derive(Clone, Copy, Default)]
struct AccountUse {
    count: u32,
    bytes: u64,
}

#[derive(Default)]
struct Table {
    sessions: HashMap<Uuid, u32>,
    accounts: HashMap<Uuid, AccountUse>,
}

/// Counts what each session and account holds in flight. Entries leave the
/// table when their count drops to zero, so the table stays as small as what
/// is in flight.
pub struct PrincipalLedger {
    table: Mutex<Table>,
    per_session: u32,
    per_account: u32,
    account_bytes: u64,
    /// What one place may hold when its account holds no bytes elsewhere
    /// (`ShareHold::add_bytes_alone_may_exceed`); at least `account_bytes`.
    lone_bytes: u64,
}

impl PrincipalLedger {
    pub fn new(per_session: u32, per_account: u32, account_bytes: u64) -> Arc<Self> {
        Self::with_lone_bytes(per_session, per_account, account_bytes, account_bytes)
    }

    /// As `new`, and a place alone in its account may hold up to
    /// `lone_bytes`.
    pub fn with_lone_bytes(
        per_session: u32,
        per_account: u32,
        account_bytes: u64,
        lone_bytes: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            table: Mutex::default(),
            per_session,
            per_account,
            account_bytes,
            lone_bytes: lone_bytes.max(account_bytes),
        })
    }

    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes one place for `session` of `account` with `bytes`, or refuses
    /// without taking anything.
    pub fn take(
        self: &Arc<Self>,
        session: Uuid,
        account: Uuid,
        bytes: u64,
    ) -> Result<ShareHold, ShareRefusal> {
        self.take_place(Some(session), account, bytes)
    }

    /// Takes one place of `account` with `bytes` that no session counts:
    /// only the account's count and bytes limit it.
    pub fn take_for_account(
        self: &Arc<Self>,
        account: Uuid,
        bytes: u64,
    ) -> Result<ShareHold, ShareRefusal> {
        self.take_place(None, account, bytes)
    }

    fn take_place(
        self: &Arc<Self>,
        session: Option<Uuid>,
        account: Uuid,
        bytes: u64,
    ) -> Result<ShareHold, ShareRefusal> {
        let mut table = self.table();
        if let Some(session) = session {
            let session_count = table.sessions.get(&session).copied().unwrap_or(0);
            if session_count >= self.per_session {
                return Err(ShareRefusal::Session);
            }
        }
        let account_use = table.accounts.get(&account).copied().unwrap_or_default();
        if account_use.count >= self.per_account {
            return Err(ShareRefusal::Account);
        }
        // A place of no bytes passes even beside an over-share response.
        if bytes > 0 && account_use.bytes.saturating_add(bytes) > self.account_bytes {
            return Err(ShareRefusal::AccountBytes);
        }
        if let Some(session) = session {
            *table.sessions.entry(session).or_insert(0) += 1;
        }
        table.accounts.insert(
            account,
            AccountUse {
                count: account_use.count + 1,
                bytes: account_use.bytes + bytes,
            },
        );
        Ok(ShareHold {
            ledger: self.clone(),
            session,
            account,
            bytes,
        })
    }

    /// How many sessions and accounts hold something.
    #[cfg(test)]
    pub fn tracked(&self) -> (usize, usize) {
        let table = self.table();
        (table.sessions.len(), table.accounts.len())
    }
}

/// One place in a `PrincipalLedger`, given back when dropped.
pub struct ShareHold {
    ledger: Arc<PrincipalLedger>,
    /// The session whose count holds this place, if any.
    session: Option<Uuid>,
    account: Uuid,
    bytes: u64,
}

impl ShareHold {
    /// Adds `bytes` to this place's share of its account, or refuses without
    /// adding anything.
    pub fn add_bytes(&mut self, bytes: u64) -> Result<(), ShareRefusal> {
        let mut table = self.ledger.table();
        let account = table
            .accounts
            .get_mut(&self.account)
            .expect("a held place has its account's entry");
        if account.bytes.saturating_add(bytes) > self.ledger.account_bytes {
            return Err(ShareRefusal::AccountBytes);
        }
        account.bytes += bytes;
        self.bytes += bytes;
        Ok(())
    }

    /// As `add_bytes`, but a place whose account holds no bytes elsewhere may
    /// grow above the account's share, up to the ledger's `lone_bytes`. Zero
    /// bytes always pass, even beside an over-share place.
    pub fn add_bytes_alone_may_exceed(&mut self, bytes: u64) -> Result<(), ShareRefusal> {
        if bytes == 0 {
            return Ok(());
        }
        let mut table = self.ledger.table();
        let account = table
            .accounts
            .get_mut(&self.account)
            .expect("a held place has its account's entry");
        let alone = account.bytes == self.bytes;
        let limit = if alone {
            self.ledger.lone_bytes
        } else {
            self.ledger.account_bytes
        };
        if account.bytes.saturating_add(bytes) > limit {
            return Err(ShareRefusal::AccountBytes);
        }
        account.bytes = account.bytes.saturating_add(bytes);
        self.bytes = self.bytes.saturating_add(bytes);
        Ok(())
    }
}

impl Drop for ShareHold {
    fn drop(&mut self) {
        let mut table = self.ledger.table();
        if let Some(session) = self.session
            && let Some(count) = table.sessions.get_mut(&session)
        {
            *count -= 1;
            if *count == 0 {
                table.sessions.remove(&session);
            }
        }
        if let Some(account) = table.accounts.get_mut(&self.account) {
            account.count -= 1;
            account.bytes -= self.bytes;
            if account.count == 0 {
                table.accounts.remove(&self.account);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_and_an_account_hold_at_most_their_caps() {
        let ledger = PrincipalLedger::new(2, 3, 100);
        let account = Uuid::new_v4();
        let session = Uuid::new_v4();
        let first = ledger.take(session, account, 10).unwrap();
        let _second = ledger.take(session, account, 10).unwrap();
        assert_eq!(
            ledger.take(session, account, 10).err(),
            Some(ShareRefusal::Session)
        );
        let _third = ledger.take(Uuid::new_v4(), account, 10).unwrap();
        assert_eq!(
            ledger.take(Uuid::new_v4(), account, 10).err(),
            Some(ShareRefusal::Account)
        );
        drop(first);
        // 20 of 100 bytes are held: 81 more is over the share.
        assert_eq!(
            ledger.take(Uuid::new_v4(), account, 81).err(),
            Some(ShareRefusal::AccountBytes)
        );
        let _fits = ledger.take(Uuid::new_v4(), account, 80).unwrap();
        // Another account has its own share.
        let _other = ledger.take(session, Uuid::new_v4(), 100).unwrap();
    }

    #[test]
    fn a_held_place_can_grow_within_its_account_share() {
        let ledger = PrincipalLedger::new(4, u32::MAX, 100);
        let account = Uuid::new_v4();
        let mut first = ledger.take(Uuid::new_v4(), account, 0).unwrap();
        let mut second = ledger.take(Uuid::new_v4(), account, 0).unwrap();
        first.add_bytes(60).unwrap();
        assert_eq!(second.add_bytes(41), Err(ShareRefusal::AccountBytes));
        second.add_bytes(40).unwrap();
        drop(first);
        second.add_bytes(60).unwrap();
        assert_eq!(second.add_bytes(1), Err(ShareRefusal::AccountBytes));
    }

    #[test]
    fn a_place_alone_in_its_account_may_pass_the_share() {
        let ledger = PrincipalLedger::with_lone_bytes(4, u32::MAX, 100, 300);
        let account = Uuid::new_v4();
        let mut first = ledger.take(Uuid::new_v4(), account, 0).unwrap();
        let mut second = ledger.take(Uuid::new_v4(), account, 0).unwrap();
        // Places without bytes do not count: `first` is alone.
        first.add_bytes_alone_may_exceed(250).unwrap();
        assert_eq!(
            second.add_bytes_alone_may_exceed(1),
            Err(ShareRefusal::AccountBytes)
        );
        drop(first);
        second.add_bytes_alone_may_exceed(30).unwrap();
        let mut third = ledger.take(Uuid::new_v4(), account, 0).unwrap();
        // Beside 30 bytes, the share holds.
        assert_eq!(
            third.add_bytes_alone_may_exceed(71),
            Err(ShareRefusal::AccountBytes)
        );
        third.add_bytes_alone_may_exceed(70).unwrap();
        drop(second);
        drop(third);
        // Alone, a place grows to `lone_bytes` and no further; a place of no
        // bytes still passes beside it.
        let mut lone = ledger.take(Uuid::new_v4(), account, 0).unwrap();
        assert_eq!(
            lone.add_bytes_alone_may_exceed(301),
            Err(ShareRefusal::AccountBytes)
        );
        lone.add_bytes_alone_may_exceed(300).unwrap();
        let mut empty = ledger.take(Uuid::new_v4(), account, 0).unwrap();
        empty.add_bytes_alone_may_exceed(0).unwrap();
        assert_eq!(
            empty.add_bytes_alone_may_exceed(1),
            Err(ShareRefusal::AccountBytes)
        );
    }

    #[test]
    fn an_account_place_is_not_counted_by_any_session() {
        let ledger = PrincipalLedger::new(1, 3, 100);
        let account = Uuid::new_v4();
        let session = Uuid::new_v4();
        let _counted = ledger.take(session, account, 0).unwrap();
        // The session is full, but an account place does not count there.
        let mut uncounted = ledger.take_for_account(account, 0).unwrap();
        assert_eq!(ledger.tracked(), (1, 1));
        // It counts against the account's places and bytes.
        uncounted.add_bytes(100).unwrap();
        assert_eq!(
            ledger.take_for_account(account, 1).err(),
            Some(ShareRefusal::AccountBytes)
        );
        let _third = ledger.take_for_account(account, 0).unwrap();
        assert_eq!(
            ledger.take_for_account(account, 0).err(),
            Some(ShareRefusal::Account)
        );
        drop(uncounted);
        drop(_third);
        drop(_counted);
        assert_eq!(ledger.tracked(), (0, 0));
    }

    #[test]
    fn released_places_leave_no_entries() {
        let ledger = PrincipalLedger::new(2, 8, 1000);
        let holds = (0..50)
            .map(|_| ledger.take(Uuid::new_v4(), Uuid::new_v4(), 7).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(ledger.tracked(), (50, 50));
        drop(holds);
        assert_eq!(ledger.tracked(), (0, 0));
        let account = Uuid::new_v4();
        let mut grown = ledger.take(Uuid::new_v4(), account, 0).unwrap();
        grown.add_bytes(500).unwrap();
        drop(grown);
        assert_eq!(ledger.tracked(), (0, 0));
        // The account's bytes went back with it.
        let _whole = ledger.take(Uuid::new_v4(), account, 1000).unwrap();
    }
}
