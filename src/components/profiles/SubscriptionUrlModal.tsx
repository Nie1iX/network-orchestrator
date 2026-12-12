import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useT } from "../../i18n";
import Modal from "../Modal";
import { useToast } from "../ui/Toast";

export default function SubscriptionUrlModal({ profileId, onClose }: { profileId: string; onClose: () => void }) {
  const t = useT();
  const toast = useToast();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const close = () => { if (!saving) onClose(); };

  const save = async (url: string) => {
    setSaving(true);
    setError(null);
    try {
      await invoke("set_subscription_url", { id: profileId, url });
      toast("info", t("detail.subscriptionUrlSaved"));
      onClose();
    } catch (failure) {
      // Do not surface arbitrary IPC errors for a field that can contain credentials.
      const invalid = "Enter a valid HTTP or HTTPS subscription URL";
      const message = failure instanceof Error ? failure.message : String(failure);
      setError(t(message === invalid ? invalid : "detail.subscriptionUrlFailed"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open
      title={t("detail.changeSubscriptionUrl")}
      onClose={close}
      maxWidth="420px"
      footer={<>
        <button type="button" disabled={saving} onClick={close}>{t("common.cancel")}</button>
        <button type="submit" form="subscription-url-form" className="btn-primary" disabled={saving}>
          {t(saving ? "common.saving" : "common.save")}
        </button>
      </>}
    >
      <form id="subscription-url-form" className="profile-form" onSubmit={(event) => {
        event.preventDefault();
        if (!saving) void save(String(new FormData(event.currentTarget).get("url") ?? ""));
      }}>
        <label>
          {t("Subscription URL")}
          <input name="url" type="password" autoComplete="off" autoFocus required disabled={saving} aria-describedby="subscription-url-hint" />
        </label>
        <p id="subscription-url-hint" className="row-hint">{t("detail.subscriptionUrlHint")}</p>
        {error && <p className="save-notice" role="alert">{error}</p>}
      </form>
    </Modal>
  );
}
