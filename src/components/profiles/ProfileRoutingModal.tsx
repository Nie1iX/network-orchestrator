import { useEffect, useState } from "react";
import { confirm } from "@tauri-apps/plugin-dialog";
import { useT } from "../../i18n";
import type { NetworkEditorState, ProfileEditorSession } from "../../profileEditing";
import type { NetworkInterface, Profile, TunnelStatus } from "../../types";
import Modal from "../Modal";
import ProfileDocumentEditor from "./ProfileDocumentEditor";

interface Props {
  profile: Profile;
  status: TunnelStatus;
  interfaces: NetworkInterface[];
  onSaved: () => Promise<void>;
  onStateChange: (state: NetworkEditorState) => void;
  onClose: () => void;
}

export default function ProfileRoutingModal({ profile, status, interfaces, onSaved, onStateChange, onClose }: Props) {
  const t = useT();
  const [session, setSession] = useState<ProfileEditorSession | null>(null);
  const dirty = session?.dirty ?? false;
  const busy = session?.busy ?? false;
  useEffect(() => onStateChange({ dirty, busy }), [dirty, busy, onStateChange]);
  useEffect(() => () => onStateChange({ dirty: false, busy: false }), [onStateChange]);

  const close = async () => {
    if (!busy && (!dirty || await confirm(t("Discard unsaved profile changes?"), { kind: "warning" }))) onClose();
  };

  return (
    <Modal open title={`${t("Routing rules")} — ${profile.name}`} onClose={() => void close()} maxWidth="1040px">
      <ProfileDocumentEditor profile={profile} status={status} interfaces={interfaces} onSaved={onSaved} onSessionChange={setSession} />
    </Modal>
  );
}
