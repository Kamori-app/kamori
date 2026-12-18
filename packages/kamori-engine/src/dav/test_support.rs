//! What the crate's tests outside this module need of the DAV bridge. Without the `dav`
//! feature there is nothing: no DAV edit and no DAV revision.

#[cfg(feature = "dav")]
use super::{DavIfMatch, DavPutRequest};
#[cfg(feature = "dav")]
use crate::durability_tests::{RESOURCE, SPACE, visible_payloads};
use crate::{DavResourceKind, LocalBridgeRunner, LocalBridgeState};
use anyhow::Result;

/// A write of a DAV client, among the local edits a crash must not leave half done.
#[cfg(feature = "dav")]
#[derive(Clone, Copy, Debug)]
pub(crate) enum DavEdit {
    DavPut,
    DavDelete,
}

/// Without the `dav` feature there is no DAV edit.
#[cfg(not(feature = "dav"))]
#[derive(Clone, Copy, Debug)]
pub(crate) enum DavEdit {}

#[cfg(feature = "dav")]
pub(crate) const DAV_EDITS: &[DavEdit] = &[DavEdit::DavPut, DavEdit::DavDelete];

#[cfg(not(feature = "dav"))]
pub(crate) const DAV_EDITS: &[DavEdit] = &[];

#[cfg(feature = "dav")]
impl DavEdit {
    pub(crate) async fn run(self, runner: &LocalBridgeRunner) -> Result<()> {
        match self {
            Self::DavPut => runner
                .state
                .put_resource(DavPutRequest {
                    kind: DavResourceKind::Calendar,
                    collection_id: SPACE.to_string(),
                    resource_id: format!("{RESOURCE}.ics"),
                    payload: visible_payloads(runner).await[0].replace("Original", "Replaced"),
                    updated_at_ms: 1,
                    if_match: Some(DavIfMatch::Any),
                    require_absence: false,
                })
                .await
                .map(drop),
            Self::DavDelete => runner
                .state
                .delete_resource(
                    DavResourceKind::Calendar,
                    SPACE.to_string(),
                    format!("{RESOURCE}.ics"),
                    DavIfMatch::Any,
                )
                .await
                .map(drop),
        }
    }

    pub(crate) fn visible_title(self) -> Option<&'static str> {
        match self {
            Self::DavPut => Some("SUMMARY:Replaced"),
            Self::DavDelete => None,
        }
    }
}

#[cfg(not(feature = "dav"))]
impl DavEdit {
    pub(crate) async fn run(self, _runner: &LocalBridgeRunner) -> Result<()> {
        match self {}
    }

    pub(crate) fn visible_title(self) -> Option<&'static str> {
        match self {}
    }
}

/// The latest revision of a DAV collection's change journal; none without the `dav`
/// feature.
#[cfg(feature = "dav")]
pub(crate) async fn latest_dav_revision(
    state: &LocalBridgeState,
    kind: DavResourceKind,
    collection_id: String,
) -> Option<u64> {
    Some(
        state
            .latest_dav_revision(kind, collection_id)
            .await
            .unwrap(),
    )
}

#[cfg(not(feature = "dav"))]
pub(crate) async fn latest_dav_revision(
    _state: &LocalBridgeState,
    _kind: DavResourceKind,
    _collection_id: String,
) -> Option<u64> {
    None
}
