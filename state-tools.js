import { UI_SNAPSHOT_KEY, validateUiSnapshot, validReference, makeUiSnapshot, exportSnapshot, validateSnapshotExport, encodeSnapshotCode, decodeSnapshotCode, reconcileSteps, reconcileGuidance, compactReviewSummary, safariFallbackPlan, layWizardSteps, snapshotExportReminder, sharedIdleWarning, contextMoveLink, parseContextMoveHash, qrMovePlan, autosavePlan, sharedIdleCountdown, serverClockLabel, signedProofReconcileSummary, approvalReviewChecklist, qrScanFallbackPlan, parsePastedContext, idempotencyHonesty, extendSnapshot, layRecoveryWizard, sharedIdlePlan, clockFreshness, storageRecoveryPlan, encryptSnapshotCode, parsePastedContextAsync, isEncryptedContextCode, contextMoveLinkFromCode } from "./state-resilience.js";
export function initStateTools(ctx) {
function currentSnapshotForExport(){
if(ctx.shopArgs && ctx.lastUiPhase) return makeUiSnapshot({phase:ctx.lastUiPhase,args:ctx.shopArgs,guided:[...ctx.guidedDone],receipt:ctx.lastReceipt,reference:ctx.shopReference});
const raw=ctx.sessionStore.getItem(UI_SNAPSHOT_KEY);
const checked=raw?validateUiSnapshot(raw):{ok:false};
return checked.ok?checked.snapshot:null;
}
function movePassphrase(){ return ctx.gateBtn("#state-move-passphrase")?.value||""; }
async function codeForExport(exported){ const pass=movePassphrase(); if(!pass) return {ok:true,code:encodeSnapshotCode(exported),encrypted:false}; const enc=await encryptSnapshotCode(exported,pass); return enc.ok?{ok:true,code:enc.code,encrypted:true,message:enc.message}:{ok:false,message:enc.message||"Encryption failed on this browser. Nothing was sent; clear the passphrase to use a plain private code."}; }
function stateToolsStatus(msg){ const el=ctx.gateBtn("#state-tools-status"); if(el) el.textContent=msg; }
function openStateTools(reason, groupId){
const tools=ctx.gateBtn("#state-tools"); if(!tools) return;
tools.dataset.openReason=reason; tools.open=true;
if(groupId){ const group=ctx.gateBtn(groupId); if(group) group.open=true; }
}
let lastExportedAt=0;
async function copyText(text,okMsg){
try{ if(!navigator.clipboard?.writeText) throw new Error("no clipboard"); await navigator.clipboard.writeText(text); stateToolsStatus(okMsg); }
catch{ const ta=ctx.gateBtn("#state-import-code"); if(ta){ta.value=text; ta.focus(); ta.select(); try{document.execCommand("copy");}catch{}} stateToolsStatus("Copy needs a manual step on this browser. The text is selected in the box below; copy it, then paste it on the other device."); }
}
function renderLaySteps(phase){ const el=ctx.gateBtn("#state-lay-steps"); if(el) el.textContent="In plain words: "+layWizardSteps(phase||ctx.lastUiPhase)[0]; const list=ctx.gateBtn("#state-lay-checklist"); if(list) list.innerHTML=ctx.shopArgs?approvalReviewChecklist(ctx.shopArgs,ctx.money).map(item=>`<li>${ctx.esc(item)}</li>`).join(""):""; const wiz=ctx.gateBtn("#state-recovery-wizard"); if(wiz) wiz.innerHTML=layRecoveryWizard(phase||ctx.lastUiPhase).map(step=>`<li>${ctx.esc(step)}</li>`).join(""); renderAutosaveClock(); }
function renderAutosaveClock(){ const reason=ctx.sessionStore.fallbackReason||ctx.localStore.fallbackReason; const a=ctx.gateBtn("#state-autosave-status"); if(a) a.textContent=autosavePlan({phase:ctx.lastUiPhase,sharedDeviceMode:ctx.sharedDeviceMode,storageReason:reason}).message+(ctx.snapshotExtendOptIn?" Extended opt-in is on: 30 minutes in this tab.":""); const c=ctx.gateBtn("#state-clock-status"); if(c) c.textContent=clockFreshness(ctx.serverClockOffset||0,ctx.serverClockCheckedAt||0).label; const st=ctx.gateBtn("#state-storage-status"); if(st){ const plan=storageRecoveryPlan(reason); st.textContent=plan.message+(reason?" "+plan.steps[0]:""); if(navigator.storage?.estimate) navigator.storage.estimate().then(est=>{ st.textContent=storageRecoveryPlan(reason,est).message+(reason?" "+plan.steps[0]:""); }).catch(()=>{}); } const ext=ctx.gateBtn("#state-extend-snapshot"); if(ext) ext.textContent=ctx.snapshotExtendOptIn?"Tab context kept 30 minutes (opt-in on)":"Keep this tab context 30 minutes (opt-in)"; }
function applyImportedSnapshot(snap){
ctx.shopArgs={...snap.args}; if(validReference(snap.reference)) ctx.shopReference=snap.reference;
ctx.restoreShopArgsToForm(snap.args); snap.guided.forEach(step=>ctx.markGuide(step)); ctx.lastUiPhase=snap.phase;
if(!ctx.sharedDeviceMode) ctx.sessionStore.setItem(UI_SNAPSHOT_KEY,JSON.stringify(snap));
ctx.gateBtn("#shop-actions").hidden=false;
if(snap.phase==="consent"||snap.phase==="paused"){
ctx.pausedShopRequest=true; ctx.gateBtn("#shop-resume").hidden=false; ctx.gateBtn("#shop-resume").textContent="Review exact order again";
ctx.setShopResult("requested","Imported context — fresh review needed",`Exact context imported: ${compactReviewSummary(snap.args,ctx.money)}. Approval was not imported and nothing was sent.`);
ctx.showStateNotice("Context imported from another device. Approval is never imported; tap “Review exact order again” for a fresh exact consent.","restore",true);
}else if(snap.phase==="unknown"){
ctx.setRetry(null); ctx.setShopResult("unknown","? Outcome unknown — not retried",reconcileGuidance(snap.reference));
ctx.showStateNotice(`Unknown outcome imported. It will not be retried automatically. ${reconcileGuidance(snap.reference)}`,"unknown",true); showReconcileWizard();
}else if(snap.phase==="allowed"&&snap.receipt){
ctx.lastReceipt=snap.receipt; ctx.approvedShopArgs={...snap.args};
ctx.setShopResult("allowed","✓ Approved and confirmed","Receipt imported. No new order was sent.");
ctx.gateRender(`Receipt ${snap.receipt.id} imported from exported context. Verify it from the signed JSON; no new approval was created.`,snap.receipt);
ctx.showStateNotice("Receipt context imported. No approval was imported and no new order was sent.","restore",true);
}else{
ctx.setShopResult("denied",snap.result?.title||"✕ Nothing was sent",snap.result?.body||"Nothing was sent.");
ctx.showStateNotice("Previous decision imported. Nothing was sent.","restore",true);
}
stateToolsStatus(`Imported: ${compactReviewSummary(snap.args,ctx.money)} · reference ${snap.reference||"none"}.`); renderLaySteps(snap.phase);
}
async function importSnapshotText(text,isCode){
let input=text; try{ const j=JSON.parse(text); if(j?.kind==="nodlatch-context-encrypted"&&j.code) input=j.code; }catch{}
const checked=await parsePastedContextAsync(input,movePassphrase());
if(!checked.ok){ stateToolsStatus(checked.message||`Import refused (${checked.reason}). Nothing was approved, imported or sent. Check the file or code and try again.`); return; }
applyImportedSnapshot(checked.snapshot);
}
function showReconcileWizard(){
const box=ctx.gateBtn("#reconcile-wizard"); if(!box) return;
box.hidden=false; openStateTools("unknown-outcome","#state-recover"); renderLaySteps("unknown");
ctx.gateBtn("#reconcile-steps").innerHTML=reconcileSteps(ctx.shopReference).map(step=>`<li>${ctx.esc(step)}</li>`).join("");
}
ctx.gateBtn("#state-export")?.addEventListener("click",async()=>{
const exported=exportSnapshot(currentSnapshotForExport());
if(!exported){ stateToolsStatus("Nothing to export yet. Review an order first; export never creates an approval."); return; }
const coded=await codeForExport(exported); if(!coded.ok){ stateToolsStatus(coded.message); return; }
const fileBody=coded.encrypted?{kind:"nodlatch-context-encrypted",version:2,code:coded.code,warning:"Encrypted context only, never an approval. Import needs the passphrase chosen on the other device."}:exported;
const blob=new Blob([JSON.stringify(fileBody,null,2)],{type:"application/json"});
const a=document.createElement("a"); a.href=URL.createObjectURL(blob); a.download="nodlatch-context.json"; a.click(); setTimeout(()=>URL.revokeObjectURL(a.href),1000);
lastExportedAt=Date.now(); stateToolsStatus(coded.encrypted?"Encrypted context file exported. The other device needs the same passphrase; importing still needs a fresh exact review.":"Context file exported. Keep it private; importing it still needs a fresh exact review.");
});
ctx.gateBtn("#state-copy-code")?.addEventListener("click",async()=>{
const exported=exportSnapshot(currentSnapshotForExport());
if(!exported){ stateToolsStatus("Nothing to copy yet. Review an order first."); return; }
const coded=await codeForExport(exported); if(!coded.ok){ stateToolsStatus(coded.message); return; } lastExportedAt=Date.now(); await copyText(coded.code,coded.encrypted?"Encrypted context code copied. Paste it on the other device and type the same passphrase there; approval is never carried.":"Context code copied. Paste it on the other device under Import; approval is never carried.");
});
ctx.gateBtn("#state-copy-reference")?.addEventListener("click",async()=>{
if(!validReference(ctx.shopReference)){ stateToolsStatus("No reference yet. Review an order first; the reference appears before anything is sent."); return; }
await copyText(ctx.shopReference,`Reference ${ctx.shopReference} copied. Use it to reconcile; never resend the same order.`);
});
ctx.gateBtn("#state-share-link")?.addEventListener("click",async()=>{
const exported=exportSnapshot(currentSnapshotForExport());
if(!exported){ stateToolsStatus("Nothing to move yet. Review an order first; the move link never carries a yes."); return; }
const coded=await codeForExport(exported); if(!coded.ok){ stateToolsStatus(coded.message); return; } lastExportedAt=Date.now(); const link=contextMoveLinkFromCode(location.origin,coded.code);
const plan=safariFallbackPlan({userAgent:navigator.userAgent,hasClipboard:!!navigator.clipboard,hasShare:!!navigator.share,hasBroadcastChannel:"BroadcastChannel" in window});
if(plan.share==="share-sheet"){ try{ await navigator.share({title:"Nodlatch context",text:"Context only, never an approval. Keep this link private.",url:link}); stateToolsStatus("Move link shared. It carries context only, never your yes."); return; }catch{} }
await copyText(link,"Move link copied. Open it on the other device; it imports context only and still needs a fresh exact review. Keep it private.");
});
ctx.gateBtn("#state-show-qr")?.addEventListener("click",async()=>{
const exported=exportSnapshot(currentSnapshotForExport());
const box=ctx.gateBtn("#state-qr-box"); const target=ctx.gateBtn("#state-qr"); const status=ctx.gateBtn("#state-qr-status");
if(!exported){ stateToolsStatus("Nothing to move yet. Review an order first; the QR never carries a yes."); return; }
const coded=await codeForExport(exported); if(!coded.ok){ stateToolsStatus(coded.message); return; } const link=contextMoveLinkFromCode(location.origin,coded.code); const plan=qrMovePlan(link);
box.hidden=false;
if(!plan.ok){ target.innerHTML=""; status.textContent=plan.message; stateToolsStatus(plan.message); return; }
try{
const { createQrCode }=await import("./qrcode.js");
const qr=createQrCode(0,"L"); qr.addData(link); qr.make();
const count=qr.getModuleCount(); const quiet=4; const size=count+quiet*2; let path="";
for(let r=0;r<count;r++) for(let c=0;c<count;c++) if(qr.isDark(r,c)) path+=`M${c+quiet} ${r+quiet}h1v1h-1z`;
target.innerHTML=`<svg viewBox="0 0 ${size} ${size}" role="img" aria-label="QR code for moving this context"><rect width="${size}" height="${size}" fill="#fff"/><path d="${path}" fill="#000"/></svg>`;
lastExportedAt=Date.now(); status.textContent=plan.message; stateToolsStatus("QR ready on this device. Nothing was uploaded or sent.");
}catch{ target.innerHTML=""; status.textContent="QR could not be made on this browser. Use Copy move link, Copy context code, or Export context file instead."; }
});
ctx.gateBtn("#state-extend-snapshot")?.addEventListener("click",()=>{
const reason=ctx.sessionStore.fallbackReason||ctx.localStore.fallbackReason;
const result=extendSnapshot(currentSnapshotForExport(),Date.now(),{sharedDeviceMode:ctx.sharedDeviceMode,storageReason:reason});
if(!result.ok){ stateToolsStatus(result.message); return; }
ctx.setSnapshotExtendOptIn(true); ctx.sessionStore.setItem(UI_SNAPSHOT_KEY,JSON.stringify(result.snapshot));
stateToolsStatus(result.message+" Until "+new Date(result.snapshot.expiresAt).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"})+"."); renderAutosaveClock();
});
ctx.gateBtn("#state-qr-fallback")?.addEventListener("click",()=>{
const plan=qrScanFallbackPlan({userAgent:navigator.userAgent,hasBarcodeDetector:"BarcodeDetector" in window});
const list=ctx.gateBtn("#state-qr-fallback-steps"); if(list){ list.hidden=false; list.innerHTML=plan.steps.map(step=>`<li>${ctx.esc(step)}</li>`).join(""); }
stateToolsStatus(plan.message);
});
ctx.gateBtn("#state-qr-copy-link")?.addEventListener("click",async()=>{
const exported=exportSnapshot(currentSnapshotForExport());
if(!exported){ stateToolsStatus("Nothing to move yet. Review an order first."); return; }
const coded=await codeForExport(exported); if(!coded.ok){ stateToolsStatus(coded.message); return; } lastExportedAt=Date.now(); await copyText(contextMoveLinkFromCode(location.origin,coded.code),"Move link copied instead of QR. Paste it on the other device, or paste the whole link into its Import box. Context only, never your yes.");
});
ctx.gateBtn("#state-import-file")?.addEventListener("change",async event=>{
const file=event.currentTarget.files?.[0]; if(!file) return;
importSnapshotText(await file.text(),false); event.currentTarget.value="";
});
ctx.gateBtn("#state-import-code-btn")?.addEventListener("click",()=>importSnapshotText(ctx.gateBtn("#state-import-code").value,true));
ctx.gateBtn("#reconcile-check")?.addEventListener("click",async()=>{
const el=ctx.gateBtn("#reconcile-status");
if(!validReference(ctx.shopReference)){ el.textContent="No reference to check yet."; return; }
el.textContent="Asking the sample shop about this reference only. The order is not resent.";
try{
const res=await ctx.fetchWithTimeout(`${ctx.SHOP_ORIGIN}/api/shop-order?reference=${encodeURIComponent(ctx.shopReference)}`,{headers:{accept:"application/json"}});
const data=await res.json().catch(()=>({}));
const honesty=idempotencyHonesty({known:!!data.known,proofKnown:!!data.proofKnown}); ctx.recordReconcile?.(data.known ? "placed" : "unknown", ctx.shopReference); el.textContent=(data.known?`Shop knows reference ${ctx.shopReference}: ${data.result||"already confirmed"}. Do not send it again.`:`Shop has no record of reference ${ctx.shopReference} in this sample instance. That alone is not proof nothing was placed; only start a fresh exact review after the shop confirms not placed.`)+" "+honesty.message; const h=ctx.gateBtn("#reconcile-honesty"); if(h) h.textContent=honesty.message;
}catch{ el.textContent=`Could not reach the shop. Nothing was resent. Keep reference ${ctx.shopReference} and check again later.`; }
});
ctx.gateBtn("#reconcile-receipt-file")?.addEventListener("change",async event=>{
const file=event.currentTarget.files?.[0]; const el=ctx.gateBtn("#reconcile-status"); if(!file) return;
try{
const parsed=JSON.parse(await file.text());
const verification=await ctx.verifyPortableReceipt(parsed);
const receipt=parsed?.receipt||parsed;
const summary=signedProofReconcileSummary({...verification,receipt},ctx.shopReference);
el.textContent=summary.message;
if(summary.placed){ ctx.recordReconcile?.("placed", ctx.shopReference); ctx.lastReceipt=receipt; ctx.addDecision("Reconciled signed receipt",ctx.shopArgs,"Signed proof verified"); }
}catch{ el.textContent="That file could not be read as a signed receipt. Nothing was resent."; }
event.currentTarget.value="";
});
ctx.gateBtn("#reconcile-placed")?.addEventListener("click",()=>{
ctx.gateBtn("#reconcile-status").textContent=`Recorded: shop confirmed placed for ${ctx.shopReference}. Keep the reference; do not send again.`;
ctx.recordReconcile?.("placed", ctx.shopReference); ctx.addDecision("Reconciled placed",ctx.shopArgs,"Shop confirmed"); ctx.clearUiSnapshot(); ctx.gateBtn("#reconcile-wizard").hidden=true;
});
ctx.gateBtn("#reconcile-not-placed")?.addEventListener("click",()=>{
ctx.gateBtn("#reconcile-status").textContent="Recorded: shop confirmed not placed. Start a brand new exact review; a new reference will be created.";
ctx.recordReconcile?.("not-placed", ctx.shopReference); ctx.addDecision("Reconciled not placed",ctx.shopArgs,"Fresh review allowed"); ctx.clearUiSnapshot(); ctx.shopReference=null; ctx.gateBtn("#reconcile-wizard").hidden=true; ctx.gateBtn("#shop-request")?.focus();
});
let sharedWarnTimer=null; let sharedCountdownTimer=null; let sharedIdleStartedAt=0;
function armSharedAutoClear(){
clearTimeout(ctx.sharedClearTimer); clearTimeout(sharedWarnTimer); clearInterval(sharedCountdownTimer); sharedIdleStartedAt=Date.now();
const btn=ctx.gateBtn("#shared-end-session"); if(btn) btn.hidden=!ctx.sharedDeviceMode;
const keep=ctx.gateBtn("#shared-keep-session"); if(keep) keep.hidden=!ctx.sharedDeviceMode;
const idle=ctx.gateBtn("#shared-idle-status"); if(idle&&!ctx.sharedDeviceMode) idle.textContent="";
if(!ctx.sharedDeviceMode) return;
sharedCountdownTimer=setInterval(()=>{ if(!ctx.sharedDeviceMode){clearInterval(sharedCountdownTimer);return;} const cd=sharedIdlePlan(Date.now()-sharedIdleStartedAt); if(idle) idle.textContent=cd.label; },1000);
sharedWarnTimer=setTimeout(()=>{ if(!ctx.sharedDeviceMode) return; const w=sharedIdleWarning(4*60*1000); if(idle) idle.textContent=w.message; openStateTools("shared-session-warning","#state-recover"); ctx.showStateNotice(w.message,"storage",true); },4*60*1000);
ctx.sharedClearTimer=setTimeout(()=>{ if(ctx.sharedDeviceMode) endSharedSession("Shared session auto-cleared after 5 minutes idle. Pattern, snapshot, approval and receipt were removed from this page."); },5*60*1000);
}
function endSharedSession(msg){
ctx.broadcastState?.("end-shared-session");
ctx.decisionHistory.length=0; ctx.gate.approval=null; ctx.setRetry(null); ctx.clearUiSnapshot(); ctx.pausedShopRequest=false;
ctx.lastReceipt=null; ctx.shopReference=null; /* consumed references stay locked for anti-replay */
try{ctx.localStore.removeItem("nodlatch-pattern-v1");ctx.localStore.removeItem("nodlatch-rule-v1");ctx.sessionStore.removeItem("nodlatch-decisions");ctx.sessionStore.removeItem(UI_SNAPSHOT_KEY);}catch{}
ctx.resetShopUI(); ctx.renderDecisionHistory(); ctx.updateRuleStatus();
const status=ctx.gateBtn("#shared-device-status"); if(status) status.textContent=msg;
ctx.showStateNotice(msg,"storage",true);
}
ctx.gateBtn("#shared-keep-session")?.addEventListener("click",()=>{ armSharedAutoClear(); const idle=ctx.gateBtn("#shared-idle-status"); if(idle) idle.textContent="Session kept. It will warn again before auto-clearing."; });
ctx.gateBtn("#shared-end-session")?.addEventListener("click",()=>endSharedSession("Shared session ended. Pattern, snapshot, approval and receipt were cleared from this page; signed stop-list memory stays for rollback protection."));
document.addEventListener("pointerdown",()=>{ if(ctx.sharedDeviceMode) armSharedAutoClear(); },{passive:true});
document.addEventListener("keydown",()=>{ if(ctx.sharedDeviceMode) armSharedAutoClear(); },{passive:true});
document.addEventListener("visibilitychange",()=>{ if(!document.hidden) renderAutosaveClock(); });
renderLaySteps(ctx.lastUiPhase);
const moveChecked=parseContextMoveHash(location.hash);
if(moveChecked.ok){ history.replaceState(null,"",location.pathname+location.search); applyImportedSnapshot(moveChecked.snapshot); openStateTools("move-link-import","#state-import"); }
else if(isEncryptedContextCode(location.hash)){ const code=location.hash.match(/NLCTX2\.[A-Za-z0-9_-]+/)[0]; history.replaceState(null,"",location.pathname+location.search); openStateTools("encrypted-move-import","#state-import"); const box=ctx.gateBtn("#state-import-code"); if(box) box.value=code; stateToolsStatus("Encrypted context received. Type the passphrase used on the other device above, then tap Import context code. Nothing was approved, imported or sent yet."); ctx.gateBtn("#state-move-passphrase")?.focus(); }
else if(location.hash.includes("move=")) stateToolsStatus("That move link could not be read. Nothing was approved, imported or sent. Ask for a fresh code or file.");
setInterval(()=>{ renderAutosaveClock(); const snap=currentSnapshotForExport(); const r=snapshotExportReminder(snap,Date.now(),lastExportedAt); if(r.remind) { ctx.showStateNotice(r.message,"expiry",true); openStateTools("snapshot-expiry-reminder","#state-send"); lastExportedAt=Date.now(); } },30000);
return { showReconcileWizard, armSharedAutoClear, endSharedSession, openStateTools };
}
