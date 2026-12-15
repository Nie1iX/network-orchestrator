import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { confirm } from "@tauri-apps/plugin-dialog";
import type { NetworkEditorState, ProfileEditorSession } from "../../profileEditing";
import Skeleton from "../ui/Skeleton";
import OverflowMenu from "../ui/OverflowMenu";
import ConnectionRuleEditor from "./ConnectionRuleEditor";
import RouteTracePanel from "../RouteTracePanel";
import { tr, useLanguage } from "../../i18n";
import { documentDiff, parseProfileDocument, rebaseSubscriptionDraft, validateEndpointReferences, type DocumentIssue, type ProfileDocument } from "../../profileDocument";
import { locateDocumentPointer } from "../../profileDocumentLocation";
import { SIMPLE_ROUTING_ACTIONS, simpleRoutingLists, updateSimpleRoutingLists, type SimpleRoutingAction } from "../../simpleRouting";
import type { NetworkInterface, Profile, RouteCheckResult, SubscriptionEndpointInfo, TunnelStatus } from "../../types";
import "./ProfileDocumentEditor.css";

interface EditorSnapshot {
  document: ProfileDocument;
  revision: string;
  endpoints: SubscriptionEndpointInfo[];
  running: boolean;
  runningRevision: string | null;
}
interface EditorPreview {
  valid: boolean;
  issues: DocumentIssue[];
  daemonValidated: boolean;
  changedPaths: string[];
  requiresReconnect: boolean;
}
interface Props {
  profile: Profile;
  status: TunnelStatus | undefined;
  interfaces: NetworkInterface[];
  onSaved: (applied?: boolean) => Promise<void>;
  onStateChange: (state: NetworkEditorState) => void;
}

interface EditorDraft {
  text: string;
  lastValid: ProfileDocument;
  issues: DocumentIssue[];
}

function fromDocument(document: ProfileDocument): EditorDraft {
  return { text: JSON.stringify(document, null, 2), lastValid: document, issues: [] };
}

export default function ProfileDocumentEditor({ profile, status, interfaces, onSaved, onStateChange }: Props) {
  useLanguage();
  const profileId = profile.id;
  const [snapshot, setSnapshot] = useState<EditorSnapshot | null>(null);
  const [draft, setDraft] = useState<EditorDraft | null>(null);
  const [showJson, setShowJson] = useState(false);
  const [simple, setSimple] = useState(true);
  const [simpleEdits, setSimpleEdits] = useState<Partial<Record<SimpleRoutingAction, string>>>({});
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [preview, setPreview] = useState<{ text: string; revision: string; result: EditorPreview } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reload, setReload] = useState(0);
  const [savedPaths, setSavedPaths] = useState<string[]>([]);
  const [appliedRevision, setAppliedRevision] = useState<string | null>(null);
  const [needsApply, setNeedsApply] = useState(false);
  const [confirmApply, setConfirmApply] = useState(false);
  const textInput = useRef<HTMLTextAreaElement>(null);
  const pendingTextJump = useRef(false);
  const text = draft?.text ?? "";
  const lastValid = draft?.lastValid;
  const validDocument = draft && draft.issues.length === 0 ? draft.lastValid : null;
  const isXray = lastValid?.profile.backend === "xray";
  const lists = useMemo(() => simple && isXray && lastValid ? simpleRoutingLists(lastValid) : null, [simple, isXray, lastValid]);
  const simpleDirty = Boolean(lists && SIMPLE_ROUTING_ACTIONS.some((action) => simpleEdits[action] !== undefined && simpleEdits[action] !== lists[action]));
  const savedText = useMemo(() => snapshot && JSON.stringify(snapshot.document, null, 2), [snapshot]);
  const savedDocument = snapshot?.document;
  const endpoints = snapshot?.endpoints;
  const referenceIssues = useMemo(() => lastValid && savedDocument && endpoints
    ? validateEndpointReferences(lastValid, endpoints, savedDocument) : [], [lastValid, endpoints, savedDocument]);
  const dirty = simpleDirty || savedText !== null && text !== savedText;
  const currentPreview = !simpleDirty && preview?.text === text && preview.revision === snapshot?.revision ? preview.result : null;
  const changedPaths = useMemo(() => showJson ? currentPreview?.changedPaths
    ?? (dirty && savedDocument && lastValid ? documentDiff(savedDocument, lastValid) : []) : [],
    [showJson, currentPreview, dirty, savedDocument, lastValid]);
  const issues = useMemo(() => [...new Map(
    [...(draft?.issues ?? []), ...referenceIssues, ...(currentPreview?.issues ?? [])]
      .map((issue) => [JSON.stringify([issue.path, issue.severity, issue.message]), issue] as const),
  ).values()], [draft?.issues, referenceIssues, currentPreview]);
  const hasErrors = issues.some((issue) => issue.severity === "error");
  const visibleIssues = issues.filter((issue) => issue.severity === "error" || issue.proxyExit);
  const otherWarnings = issues.filter((issue) => issue.severity === "warning" && !issue.proxyExit);
  const isRunning = status ? status.state === "running" : snapshot?.running ?? false;
  const canRebase = snapshot?.document.profile.backend === "xray" && Boolean(snapshot.document.profile.subscription);

  const session: ProfileEditorSession = useMemo(() => ({
    profileId, document: validDocument, revision: snapshot?.revision ?? null,
    runningRevision: appliedRevision, endpoints: snapshot?.endpoints ?? [], dirty, busy,
  }), [profileId, validDocument, snapshot?.revision, snapshot?.endpoints, appliedRevision, dirty, busy]);
  useEffect(() => onStateChange({ dirty, busy }), [dirty, busy, onStateChange]);

  useEffect(() => {
    let cancelled = false;
    setError(null);
    invoke<EditorSnapshot>("get_profile_document", { id: profileId }).then((value) => {
      if (cancelled) return;
      setSnapshot(value);
      setDraft(fromDocument(value.document));
      setSimpleEdits({});
      setAppliedRevision(value.runningRevision);
      setPreview(null);
      setSavedPaths([]);
      setNeedsApply(false);
      setSelectedPath(null);
      setConfirmApply(false);
    }).catch((failure: unknown) => { if (!cancelled) setError(String(failure)); });
    return () => { cancelled = true; };
  }, [profileId, reload]);

  useEffect(() => {
    if (!pendingTextJump.current || !selectedPath || !showJson || !draft) return;
    const range = locateDocumentPointer(draft.text, selectedPath);
    if (range && textInput.current) {
      textInput.current.focus();
      textInput.current.setSelectionRange(range.start, range.end);
      pendingTextJump.current = false;
    }
  }, [selectedPath, showJson]);

  const updateDraft = useCallback((next: EditorDraft) => {
    setDraft(next);
    setPreview(null);
    setError(null);
    setConfirmApply(false);
  }, []);
  const updateDocument = useCallback((document: ProfileDocument) => updateDraft(fromDocument(document)), [updateDraft]);
  const updateText = (next: string) => {
    if (!draft) return;
    const result = parseProfileDocument(next);
    updateDraft({ text: next, lastValid: result.document ?? draft.lastValid, issues: result.issues });
  };
  const finishSimpleEdits = () => {
    if (!draft || !Object.keys(simpleEdits).length) return draft;
    try {
      const updated = simpleDirty ? updateSimpleRoutingLists(draft.lastValid, simpleEdits) : draft.lastValid;
      setSimpleEdits({});
      if (updated === draft.lastValid) return draft;
      const next = fromDocument(updated);
      updateDraft(next);
      return next;
    } catch {
      setError(tr("Enter a site or network without credentials."));
      return null;
    }
  };
  const changeView = (next: boolean) => {
    if (next === simple || !finishSimpleEdits()) return;
    setSelectedPath(null);
    setSimple(next);
  };
  const selectTextPath = (path: string) => {
    const next = finishSimpleEdits();
    if (!next) return;
    pendingTextJump.current = true;
    setSelectedPath(path);
    setShowJson(true);
    if (showJson && textInput.current) {
      const range = locateDocumentPointer(next.text, path);
      if (range) {
        textInput.current.focus();
        textInput.current.setSelectionRange(range.start, range.end);
        pendingTextJump.current = false;
      }
    }
  };
  const currentDraft = async (base: EditorSnapshot, source: EditorDraft) => {
    const document = source.lastValid;
    if (!canRebase) return { base, document, text: source.text };
    const latest = await invoke<EditorSnapshot>("get_profile_document", { id: profileId });
    if (latest.revision === base.revision) return { base, document, text: source.text };
    const rebased = rebaseSubscriptionDraft(base.document, document, latest.document, latest.endpoints);
    if (!rebased) throw new Error(tr("The saved profile changed and could not be merged with your draft. Your edits are still in the editor."));
    const next = fromDocument(rebased);
    setSnapshot(latest);
    updateDraft(next);
    if (validateEndpointReferences(rebased, latest.endpoints, latest.document).some((issue) => issue.severity === "error")) return null;
    return { base: latest, document: rebased, text: next.text };
  };
  const validate = async () => {
    if (!snapshot || !validDocument || busy) return;
    const source = finishSimpleEdits();
    if (!source) return;
    setBusy(true);
    setError(null);
    setConfirmApply(false);
    try {
      const current = await currentDraft(snapshot, source);
      if (!current) return;
      const result = await invoke<EditorPreview>("preview_profile_document", { id: profileId, document: current.document, expectedRevision: current.base.revision });
      setPreview({ text: current.text, revision: current.base.revision, result });
    } catch (failure) { setError(failure instanceof Error ? failure.message : String(failure)); }
    finally { setBusy(false); }
  };
  const save = async () => {
    if (!snapshot || !draft || !validDocument || !currentPreview?.valid || hasErrors || busy) return;
    setBusy(true);
    setError(null);
    try {
      const current = await currentDraft(snapshot, draft);
      if (!current) return;
      const saved = await invoke<EditorSnapshot>("save_profile_document", { id: profileId, document: current.document, expectedRevision: current.base.revision });
      const paths = documentDiff(current.base.document, saved.document);
      const normalized = fromDocument(saved.document);
      setSnapshot(saved);
      setDraft(normalized);
      setSavedPaths((previous) => [...new Set([...previous, ...paths])]);
      setNeedsApply((previous) => previous || isRunning && paths.length > 0);
      setPreview(current.base === snapshot ? { text: normalized.text, revision: saved.revision, result: { ...currentPreview, changedPaths: paths } } : null);
      setConfirmApply(false);
      await onSaved();
    } catch (failure) { setError(failure instanceof Error ? failure.message : String(failure)); }
    finally { setBusy(false); }
  };
  const apply = async () => {
    if (!snapshot || dirty || !currentPreview?.valid || hasErrors || busy) return;
    setBusy(true);
    setError(null);
    try {
      const result = await invoke<TunnelStatus>("apply_profile_document", { id: profileId, expectedRevision: snapshot.revision });
      if (result.state !== "running") throw new Error(result.message ?? tr("The connection did not start. The saved profile and draft were retained."));
      setAppliedRevision(snapshot.revision);
      setNeedsApply(false);
      setSavedPaths([]);
      setConfirmApply(false);
      await onSaved(true);
    } catch (failure) { setError(String(failure)); }
    finally { setBusy(false); }
  };

  const renderRules = (explanation: RouteCheckResult | null) => snapshot && draft && <ConnectionRuleEditor
    document={draft.lastValid} endpoints={snapshot.endpoints} interfaces={interfaces} selectedPath={selectedPath}
    onSelect={setSelectedPath} onChange={updateDocument}
    disabled={busy || !validDocument} explanation={explanation}
  />;
  return <section className="profile-document-session" aria-label={tr("Routing rules")}>
    <header className="profile-editor-toolbar">
      <span className="profile-editor-footer-note">{busy ? tr("Working…") : dirty ? tr("Unsaved changes") : tr("Saving never reconnects the tunnel.")}</span>
      <div className="profile-editor-session-actions">
        <button type="button" disabled={busy || !validDocument || !canRebase && referenceIssues.some((issue) => issue.severity === "error")} onClick={() => { void validate(); }}>{tr("Check draft")}</button>
        <button type="button" className="btn-primary" disabled={busy || !dirty || !currentPreview?.valid || hasErrors} onClick={() => { void save(); }}>{tr("Save profile")}</button>
        {snapshot && <OverflowMenu title={tr("Advanced")} items={[
          ...(!showJson ? [{ label: tr("Edit profile JSON"), onClick: () => { if (finishSimpleEdits()) setShowJson(true); }, disabled: busy }] : []),
          ...(!showJson && selectedPath ? [{ label: tr("Show selected rule in JSON"), onClick: () => selectTextPath(selectedPath), disabled: busy }] : []),
          { label: tr("Reload saved profile"), disabled: busy, onClick: async () => {
            if (!dirty || await confirm(tr("Discard unsaved profile changes?"), { kind: "warning" })) setReload((value) => value + 1);
          } },
        ]} />}
      </div>
    </header>
    {error && <div className="save-notice" role="alert">{error}{!snapshot && <button type="button" onClick={() => setReload((value) => value + 1)}>{tr("Retry")}</button>}</div>}
    {!snapshot || !draft ? !error && <Skeleton height="320px" /> : <div className="profile-document-editor">
      {showJson && <div className="profile-editor-toolbar">
        <button type="button" className="btn-sm" onClick={() => setShowJson(false)}>{tr("Back to rules")}</button>
      </div>}
      {!validDocument && <div className="save-notice" role="alert">{tr("Invalid JSON: rules show the last valid draft and cannot be edited or saved.")}</div>}
      {!showJson && isXray && <div className="segmented routing-view-switch" role="group" aria-label={tr("Routing view")}>
        <button type="button" className="btn-sm" aria-pressed={simple} disabled={busy} onClick={() => changeView(true)}>{tr("Simple")}</button>
        <button type="button" className="btn-sm" aria-pressed={!simple} disabled={busy} onClick={() => changeView(false)}>{tr("Detailed")}</button>
      </div>}
      {visibleIssues.length > 0 && <section className="profile-editor-issues" aria-label={tr("Validation issues")}>
        {visibleIssues.map((issue, index) => <div key={`${issue.path}-${index}`} className="save-notice" role={issue.severity === "error" ? "alert" : undefined}>
          <span>{tr(issue.message, issue.proxyExit)}</span>
          <button type="button" className={issue.proxyExit ? "btn-ghost btn-sm" : "btn-ghost btn-sm mono"}
            onClick={() => selectTextPath(issue.path)}>{issue.proxyExit ? tr("Profile JSON") : issue.path || "/"}</button>
        </div>)}
      </section>}
      <div className="profile-editor-workspace">
        {showJson ? <section className="profile-editor-source">
          <div className="profile-editor-source-head"><label htmlFor="profile-document-json">{tr("Profile JSON")}</label>{selectedPath && <code>{selectedPath}</code>}</div>
          <textarea ref={textInput} id="profile-document-json" spellCheck={false} value={text} disabled={busy} onChange={(event) => updateText(event.target.value)} />
        </section> : lists ? <section className="simple-routing">
          <p className="row-hint">{tr("One site or selector per line. New entries come after existing user rules; use Detailed for priority, imported rules and pinned nodes.")}</p>
          <div className="simple-routing-lists">
            {SIMPLE_ROUTING_ACTIONS.map((action) => <label key={action}>
              <span>{tr(action === "block" ? "Block" : action === "direct" ? "Direct" : "Proxy")}</span>
              <textarea rows={9} spellCheck={false} autoComplete="off" disabled={busy || !validDocument}
                value={simpleEdits[action] ?? lists[action]} onChange={(event) => {
                  const value = event.target.value;
                  setSimpleEdits((previous) => ({ ...previous, [action]: value }));
                  setError(null);
                  setConfirmApply(false);
                }} />
            </label>)}
          </div>
        </section> : isXray ? <RouteTracePanel mode="setup" context={session} profile={profile} renderRules={renderRules} /> : renderRules(null)}
      </div>
      {currentPreview && <div className="runtime-notice" role="status">{currentPreview.valid ? currentPreview.daemonValidated ? tr("The daemon accepted the generated configuration.") : draft.lastValid.profile.backend === "mihomo" ? tr("Local profile validation passed; privileged validation was not performed.") : tr("Local profile validation passed. Privileged Xray validation was not performed for this backend.") : tr("The draft was rejected. Nothing was saved or reconnected.")}</div>}
      {otherWarnings.length > 0 && <details className="profile-editor-diff">
        <summary>{tr("Warnings")}</summary>
        <ul>{otherWarnings.map((issue, index) => <li key={`${issue.path}-${index}`}>
          {tr(issue.message)} <button type="button" className="btn-ghost btn-sm mono" onClick={() => selectTextPath(issue.path)}>{issue.path || "/"}</button>
        </li>)}</ul>
      </details>}
      {showJson && <>
        <dl className="profile-editor-revisions">
          <div><dt>{tr("Saved revision")}</dt><dd><code>{snapshot.revision.slice(0, 12)}</code></dd></div>
          <div><dt>{tr("Running revision")}</dt><dd>{isRunning ? appliedRevision ? <code>{appliedRevision.slice(0, 12)}</code> : tr("Unknown — reconnect to apply the saved profile") : tr("Not running")}</dd></div>
        </dl>
        {changedPaths.length > 0 && <details className="profile-editor-diff"><summary>{tr("Changed JSON paths")} ({changedPaths.length})</summary>
          <ul>{changedPaths.map((path) => <li key={path}><button type="button" className="btn-ghost btn-sm mono" onClick={() => selectTextPath(path)}>{path}</button></li>)}</ul>
        </details>}
      </>}
      {(needsApply || currentPreview?.valid && !dirty) && <div className="profile-editor-apply">
        <div>{needsApply ? <strong>{tr("Saved changes require an explicit reconnect.")}</strong> : tr("Apply the saved profile only when you are ready to change the connection.")}</div>
        {!confirmApply ? <button type="button" disabled={busy || dirty || !currentPreview?.valid || hasErrors} onClick={() => setConfirmApply(true)}>{isRunning ? tr("Review reconnect") : tr("Review connection")}</button> : <div className="save-notice">
          <p>{tr("This explicitly stops the current profile if running, then connects its saved revision. Existing connections may be interrupted.")}</p>
          {!appliedRevision && isRunning && <p>{tr("The running revision is unknown; an exact diff against the running configuration is unavailable.")}</p>}
          <ul>{savedPaths.map((path) => <li key={path}><code>{path}</code></li>)}</ul>
          <button type="button" disabled={busy} onClick={() => { void apply(); }}>{isRunning ? tr("Reconnect saved profile") : tr("Connect saved profile")}</button>
          <button type="button" disabled={busy} onClick={() => setConfirmApply(false)}>{tr("Cancel")}</button>
        </div>}
      </div>}
    </div>}
  </section>;
}
