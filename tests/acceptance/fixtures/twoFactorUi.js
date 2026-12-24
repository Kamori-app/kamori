// The two production dialogs that ask for a two-factor code.
import { mount } from "svelte";
import SignInModal from "../../../apps/web-frontend/src/lib/components/app/SignInModal.svelte";
import SettingsModal from "../../../apps/web-frontend/src/lib/components/app/SettingsModal.svelte";
import { appState } from "../../../apps/web-frontend/src/lib/stores/app";
import { tokenStore } from "../../../apps/web-frontend/src/lib/auth/tokenStore";
const open = (accessToken) => {
  if (accessToken) tokenStore.setAccessToken(accessToken);
  appState.update((state) => ({ ...state, cloudBaseUrl: location.origin, currentUsername: "synthetic-owner", accessToken }));
};
window.twoFactorUi = {
  signIn() { open(null); mount(SignInModal, { target: document.body, props: { open: true, embedded: true } }); },
  settings(section) { open("synthetic-access"); mount(SettingsModal, { target: document.body, props: { open: true, embedded: true, section } }); },
};
