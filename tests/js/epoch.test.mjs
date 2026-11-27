import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {TimelineCoordinator} from '../../packages/runtime/coordinator.mjs';
import {encodeCanonical,decodeCanonical} from '../../packages/runtime/canonical.mjs';
import {encodeSeal,sha256} from '../../packages/runtime/seal.mjs';
import {epochPayload} from '../../packages/protocol/epoch-codec.mjs';
import {publication,PublicationWindow} from '../../packages/observation/publication.mjs';
import {verifyPinnedPublication,verifyRetainedPredecessor,verifyCertificatePublication,PublicationSequence,ArtifactAssembler} from '../../packages/client/verification.mjs';
import {hex,unhex} from '../../packages/protocol/bytes.mjs';
import {LifeInputKernel} from '../../packages/kernels/life-input.mjs';
import {board,encodeBoard,decodeBoard} from '../../packages/kernels/life.mjs';
const identity={source_id:'01'.repeat(32),rules_hash:'02'.repeat(32),config_hash:'03'.repeat(32),schema_hash:'04'.repeat(32)};
const next={...identity,rules_hash:'05'.repeat(32),schema_hash:'06'.repeat(32)};
const out={state:Uint8Array.of(4),events:Uint8Array.of(7),scores:Uint8Array.of(9)};
class Cursor{
 constructor(done=0){this.done=done;}
 step(budget){const used=Math.min(budget,3-this.done);this.done+=used;return {used,complete:this.done===3};}
 snapshot(){return encodeCanonical({done:this.done});}
 result(){assert.equal(this.done,3);return {state:Uint8Array.of(3),events:Uint8Array.of(6),scores:Uint8Array.of(9)};}
}
const toy={begin:()=>new Cursor(),restore:(b,h)=>{assert.equal(sha256(b),h);return new Cursor(decodeCanonical(b).done);}};
function fresh(){return TimelineCoordinator.create(Uint8Array.of(0),identity,{logical_start:0n,source_from:0n,source_anchor:'00'.repeat(32)},toy);}
function finish(h,end){h.seal(end);while(h.status().phase==='running')h.advance(3);h.publish(h.status().ready_hash);}
function committed(){const h=fresh();h.ingestPrefix(0n,['aa',null],'ab'.repeat(32));finish(h,1n);return h;}
const action=e=>({kind:'transition',epoch:e,state_hex:hex(out.state),event_hex:hex(out.events),score_hex:hex(out.scores)});
const ticket=p=>verifyPinnedPublication(p.bytes,p.sha256);
const rehash=e=>{e.transition_hash=sha256(epochPayload(e));return e;};

test('shared Rust/JS epoch commitments and both seal encodings are byte identical',()=>{
 const f=JSON.parse(readFileSync(new URL('../fixtures/epoch-v1.json',import.meta.url)));
 const h=committed(),old=publication(h.publicationRecord());
 assert.equal(hex(old.bytes),f.previous_publication_hex);
 const e=h.prepareTransition(next,out,'cd'.repeat(32));
 assert.equal(hex(encodeCanonical(e)),f.epoch_hex);
 h.apply(action(e));assert.equal(h.status().version,6);
 assert.equal(hex(publication(h.publicationRecord()).bytes),f.checkpoint_publication_hex);
 finish(h,2n);
 assert.equal(hex(encodeSeal(h.committed().seal)),f.successor_seal_hex);
 assert.equal(hex(publication(h.publicationRecord()).bytes),f.successor_publication_hex);
 assert.equal(encodeSeal(old.data.head.seal).length,308);assert.equal(encodeSeal(h.committed().seal).length,340);
});

test('transition is atomic before/after persistence, idempotent after restore and later seals',()=>{
 for(const fault of ['before','after']){
  let h=committed();const old=h.snapshot(),e=h.prepareTransition(next,out,'cd'.repeat(32));
  assert.throws(()=>h.apply(action(e),fault),/commit/);
  if(fault==='before')assert.deepEqual(h.snapshot(),old);
  h=TimelineCoordinator.restore(h.snapshot(),sha256(h.snapshot()),toy);h.apply(action(e));
  const saved=h.snapshot();h.apply(action(e));assert.deepEqual(h.snapshot(),saved);
  finish(h,2n);h=TimelineCoordinator.restore(h.snapshot(),sha256(h.snapshot()),toy);
  const later=h.snapshot();h.apply(action(e));assert.deepEqual(h.snapshot(),later);
  const second=h.prepareTransition({...next,config_hash:'ff'.repeat(32)},out,'cd'.repeat(32));
  assert.equal(second.version,2);assert.equal(second.transition_index,2n);assert.equal(second.previous_publication_hex,'');
 }
});

test('uncommitted, unfinished, reserved or unretired work cannot change epoch',()=>{
 const states=[fresh(),committed(),committed(),committed()];
 states[1].ingestPrefix(2n,['aa'],'bc'.repeat(32));states[2].seal(2n);states[3].ingestOrdered(2n,10n,[],'bc'.repeat(32));
 for(const h of states){const saved=h.snapshot();assert.throws(()=>h.prepareTransition(next,out,'cd'.repeat(32)),/boundary/);assert.deepEqual(h.snapshot(),saved);}
});

test('wrong predecessor, source, corrupted output and metadata fail without mutation',()=>{
 const h=committed(),e=h.prepareTransition(next,out,'cd'.repeat(32)),saved=h.snapshot();
 for(const mutate of [
  a=>a.epoch.metadata_hash='ee'.repeat(32),a=>a.state_hex='00',
  a=>rehash(Object.assign(a.epoch,{source_cursor:3n})),a=>rehash(Object.assign(a.epoch,{source_anchor:'00'.repeat(32)})),
  a=>{const p=decodeCanonical(unhex(a.epoch.previous_publication_hex));p.head.state_hash='ff'.repeat(32);a.epoch.previous_publication_hex=hex(encodeCanonical(p));rehash(a.epoch);},
  a=>{a.epoch.new_identity.source_id='ff'.repeat(32);rehash(a.epoch);},
  a=>{const p=decodeCanonical(unhex(a.epoch.previous_publication_hex));p.head.seal.previous_manifest='ff'.repeat(32);a.epoch.previous_publication_hex=hex(encodeCanonical(p));rehash(a.epoch);},
 ]){const a=structuredClone(action(e));mutate(a);assert.throws(()=>h.apply(a));assert.deepEqual(h.snapshot(),saved);}
 const other=committed();finish(other,2n);const later=other.prepareTransition(next,out,'cd'.repeat(32));assert.throws(()=>h.apply(action(later)),/predecessor/);
 assert.throws(()=>h.prepareTransition(identity,out,'cd'.repeat(32)),/identity/);
});

test('certified-content chain crosses once, retains predecessor and survives eviction/fresh startup',async()=>{
 const h=committed(),window=new PublicationWindow({maxSegments:2}),old=publication(h.publicationRecord());window.retain(h.publicationRecord());
 const oldCopy=old.bytes.slice(),e=h.prepareTransition(next,out,'cd'.repeat(32));h.apply(action(e));
 const checkpoint=publication(h.publicationRecord());window.retain(h.publicationRecord());
 const seq=new PublicationSequence(),oldTicket=await ticket(old),checkpointTicket=await ticket(checkpoint);
 seq.accept(oldTicket);seq.accept(checkpointTicket);
 const retained=await verifyRetainedPredecessor(old.bytes,checkpointTicket);assert.equal(retained.root_hash,old.sha256);
 const assembler=new ArtifactAssembler(checkpointTicket,'state');await assembler.accept(0,out.state);assert.deepEqual(await assembler.finish(),out.state);
 finish(h,2n);const successor=publication(h.publicationRecord());window.retain(h.publicationRecord());
 seq.accept(await ticket(successor));await verifyRetainedPredecessor(checkpoint.bytes,await ticket(successor));
 assert.throws(()=>window.catalog(old.sha256),/resync/);assert.deepEqual(old.bytes,oldCopy);
 finish(h,3n);const latest=publication(h.publicationRecord());window.retain(h.publicationRecord());
 const freshClient=new PublicationSequence();freshClient.accept(await ticket(latest));
 const behind=new PublicationSequence();behind.accept(oldTicket);const latestTicket=await ticket(latest);assert.throws(()=>behind.accept(latestTicket),/resync/);
 behind.resync(await ticket(latest));assert.equal(behind.last.publication.head.segment_id,3n);
 assert.throws(()=>seq.resync(oldTicket),/changed/);
 // Restore validates the embedded predecessor even when no old publication is retained.
 let record=decodeCanonical(h.snapshot());record.journal.epoch.previous_publication_hex='00';
 const damaged=encodeCanonical(record);assert.throws(()=>TimelineCoordinator.restore(damaged,sha256(damaged),toy));
});

test('client rejects altered epoch commitments, current identity and epoch seal binding',async()=>{
 const h=committed(),e=h.prepareTransition(next,out,'cd'.repeat(32));h.apply(action(e));finish(h,2n);
 const p=publication(h.publicationRecord());
 for(const mutate of [v=>v.epoch.metadata_hash='ff'.repeat(32),v=>v.identity.rules_hash='ff'.repeat(32),v=>v.head.seal.epoch_hash='ff'.repeat(32),v=>v.epoch.previous_publication_hex='00']){
  const v=decodeCanonical(p.bytes);mutate(v);const bytes=encodeCanonical(v);await assert.rejects(verifyPinnedPublication(bytes,sha256(bytes)));
 }
});

test('independent Life kernel runs unchanged before and after an application-supplied epoch',()=>{
 const h=TimelineCoordinator.create(encodeBoard(board(4,4,Array(16).fill(0))),identity,{logical_start:0n,source_from:0n},LifeInputKernel);
 finish(h,1n);const before=unhex(h.committed().state_hex),o={state:before,events:new Uint8Array(),scores:new Uint8Array()};
 const e=h.prepareTransition(next,o,'cd'.repeat(32));h.apply({kind:'transition',epoch:e,state_hex:hex(o.state),event_hex:'',score_hex:''});
 assert.deepEqual(unhex(h.committed().state_hex),before);finish(h,2n);
 assert.equal(h.committed().seal.epoch_hash,e.transition_hash);
 TimelineCoordinator.restore(h.snapshot(),sha256(h.snapshot()),LifeInputKernel);
});

test('second and subsequent generic epochs are bounded, replayable and client-verifiable',async()=>{
 const h=TimelineCoordinator.create(encodeBoard(board(4,4,Array(16).fill(0))),identity,{logical_start:0n,source_from:0n},LifeInputKernel);
 finish(h,1n);let state=unhex(h.committed().state_hex),o={state,events:new Uint8Array(),scores:new Uint8Array()};
 const first=h.prepareTransition(next,o,'a1'.repeat(32));h.apply({kind:'transition',epoch:first,state_hex:hex(state),event_hex:'',score_hex:''});finish(h,2n);
 const beforeSecond=publication(h.publicationRecord()),secondIdentity={...next,config_hash:'07'.repeat(32)};
 state=unhex(h.committed().state_hex);o={state,events:new Uint8Array(),scores:new Uint8Array()};
 const second=h.prepareTransition(secondIdentity,o,'a2'.repeat(32));
 assert.equal(second.version,2);assert.equal(second.transition_index,2n);assert.equal(second.previous_publication_hex,'');
 assert.equal(second.predecessor.publication_hash,beforeSecond.sha256);
 const secondAction={kind:'transition',epoch:second,state_hex:hex(state),event_hex:'',score_hex:''},savedBefore=h.snapshot();
 assert.throws(()=>h.apply(secondAction,'before'),/commit/);assert.deepEqual(h.snapshot(),savedBefore);
 for(const mutate of [e=>e.predecessor.publication_hash='ff'.repeat(32),e=>e.previous_chain_hash='ff'.repeat(32),e=>e.transition_index=3n]){
  const wrong=structuredClone(secondAction);mutate(wrong.epoch);rehash(wrong.epoch);assert.throws(()=>h.apply(wrong),/predecessor|index/);assert.deepEqual(h.snapshot(),savedBefore);
 }
 h.apply(secondAction);
 const secondCheckpoint=publication(h.publicationRecord());assert.equal(secondCheckpoint.data.version,8);
 const sequence=new PublicationSequence(),beforeTicket=await ticket(beforeSecond),secondTicket=await ticket(secondCheckpoint);
 sequence.accept(beforeTicket);sequence.accept(secondTicket);
 assert.equal((await verifyRetainedPredecessor(beforeSecond.bytes,secondTicket)).root_hash,beforeSecond.sha256);
 const fresh=new PublicationSequence();fresh.accept(await ticket(secondCheckpoint));
 finish(h,3n);const beforeThird=publication(h.publicationRecord());sequence.accept(await ticket(beforeThird));
 const thirdIdentity={...secondIdentity,schema_hash:'08'.repeat(32)};state=unhex(h.committed().state_hex);o={state,events:new Uint8Array(),scores:new Uint8Array()};
 const third=h.prepareTransition(thirdIdentity,o,'a3'.repeat(32));
 assert.equal(third.version,2);assert.equal(third.transition_index,3n);
 assert.ok(Math.abs(encodeCanonical(third).length-encodeCanonical(second).length)<512,'epoch proof must not recursively grow');
 h.apply({kind:'transition',epoch:third,state_hex:hex(state),event_hex:'',score_hex:''});
 const thirdCheckpoint=publication(h.publicationRecord()),thirdTicket=await ticket(thirdCheckpoint);
 sequence.accept(thirdTicket);await verifyRetainedPredecessor(beforeThird.bytes,thirdTicket);
 const saved=h.snapshot();h.apply({kind:'transition',epoch:third,state_hex:hex(state),event_hex:'',score_hex:''});assert.deepEqual(h.snapshot(),saved);
});


test('v7 certificate binding is required before cross-epoch sequencing',async()=>{
 const h=committed(),old=publication(h.publicationRecord()),e=h.prepareTransition(next,out,'cd'.repeat(32));h.apply(action(e));
 const p=publication(h.publicationRecord()),policy={canister_id:'toy-canister',network:'pocketic-local',now_ns:1000n,max_age_ns:100n,max_future_ns:10n};
 const verify=root=>async()=>({canister_id:policy.canister_id,network:policy.network,certificate_time_ns:1000n,certified_data_hex:root});
 const before=await verifyCertificatePublication(old.bytes,Uint8Array.of(1),policy,verify(old.sha256));
 const after=await verifyCertificatePublication(p.bytes,Uint8Array.of(2),policy,verify(p.sha256));
 const sequence=new PublicationSequence();sequence.accept(before);sequence.accept(after);
 await assert.rejects(verifyCertificatePublication(p.bytes,Uint8Array.of(2),policy,verify(old.sha256)),/root mismatch/);
 assert.throws(()=>sequence.resync(before),/changed/);
 await assert.rejects(verifyCertificatePublication(p.bytes,Uint8Array.of(2),policy,null),/unavailable/);
});

test('explicit same-identity checkpoints and consecutive idle checkpoints advance no logical or source time',async()=>{
 let h=committed();h.apply(action(h.prepareTransition(next,out,'cd'.repeat(32))));
 const sequence=new PublicationSequence(),window=new PublicationWindow({maxSegments:8});
 let old=publication(h.publicationRecord());sequence.accept(await ticket(old));window.retain(h.publicationRecord());
 const sizes=[];
 for(let n=0;n<48;n++){
  const saved=h.snapshot(),e=h.prepareCheckpoint(out,sha256(encodeCanonical({domain:'application-context-v1',observed_ns:BigInt(n+1)*86400000000000n})));
  assert.equal(e.version,3);assert.deepEqual(e.new_identity,next);assert.equal(e.logical_boundary,1n);assert.equal(e.source_cursor,2n);
  assert.throws(()=>h.prepareTransition(next,out,'ef'.repeat(32)),/boundary|identity/);
  const a=action(e);if(n===0){assert.throws(()=>h.apply(a,'before'),/commit/);assert.deepEqual(h.snapshot(),saved);}
  h.apply(a);h=TimelineCoordinator.restore(h.snapshot(),sha256(h.snapshot()),toy);
  const p=publication(h.publicationRecord()),t=await ticket(p);assert.equal(p.data.version,9);sequence.accept(t);
  assert.equal((await verifyRetainedPredecessor(old.bytes,t)).root_hash,old.sha256);window.retain(h.publicationRecord());
  const previous=await ticket(old);assert.throws(()=>sequence.accept(previous));assert.throws(()=>sequence.resync(previous));assert.equal(sequence.last,t);
  const after=h.snapshot();h.apply(a);assert.deepEqual(h.snapshot(),after);sizes.push(p.bytes.length);old=p;
 }
 assert.ok(Math.max(...sizes)<8192);assert.ok(Math.max(...sizes)-Math.min(...sizes)<512);
 finish(h,2n);sequence.accept(await ticket(publication(h.publicationRecord())));assert.equal(h.committed().seal.logical_start,1n);assert.equal(h.committed().seal.source_from,2n);
});

test('checkpoint context, identity, source and predecessor corruption fail without changing the host',()=>{
 const h=committed();h.apply(action(h.prepareTransition(next,out,'cd'.repeat(32))));const saved=h.snapshot(),e=h.prepareCheckpoint(out,'ef'.repeat(32));
 for(const alter of [x=>x.new_identity.rules_hash='ff'.repeat(32),x=>x.source_cursor++,x=>x.logical_boundary++,x=>x.source_anchor='ff'.repeat(32),x=>x.predecessor.publication_hash='ff'.repeat(32),x=>x.previous_chain_hash='ff'.repeat(32),x=>x.transition_index++]){
  const a=action(structuredClone(e));alter(a.epoch);rehash(a.epoch);assert.throws(()=>h.apply(a));assert.deepEqual(h.snapshot(),saved);
 }
 const a=action(structuredClone(e));a.epoch.metadata_hash='ff'.repeat(32);assert.throws(()=>h.apply(a),/commitment/);assert.deepEqual(h.snapshot(),saved);
 h.ingestPrefix(2n,['aa'],'ab'.repeat(32));const pending=h.snapshot();assert.throws(()=>h.prepareCheckpoint(out,'ef'.repeat(32)),/boundary/);assert.deepEqual(h.snapshot(),pending);
});

test('independent Life resumes after consecutive context checkpoints without artificial aging ticks',()=>{
 const h=TimelineCoordinator.create(encodeBoard(board(4,4,Array(16).fill(0))),identity,{logical_start:0n,source_from:0n},LifeInputKernel);finish(h,1n);
 const state=unhex(h.committed().state_hex),o={state,events:new Uint8Array(),scores:new Uint8Array()};h.apply({kind:'transition',epoch:h.prepareTransition(next,o,'cd'.repeat(32)),state_hex:hex(state),event_hex:'',score_hex:''});
 for(let n=0;n<3;n++){const e=h.prepareCheckpoint(o,sha256(encodeCanonical({domain:'independent-life-context-v1',elapsed_ns:BigInt(n+1)*86400000000000n})));h.apply({kind:'transition',epoch:e,state_hex:hex(state),event_hex:'',score_hex:''});assert.deepEqual(unhex(h.committed().state_hex),state);assert.equal(h.committed().logical_end,1n);}
 finish(h,2n);assert.equal(decodeBoard(unhex(h.committed().state_hex)).generation,2n);
});

test('same-identity v3 checkpoint bytes match the independent Rust public vector',()=>{
 const h=committed();h.apply(action(h.prepareTransition(next,out,'cd'.repeat(32))));
 const previous=publication(h.publicationRecord()),one=h.prepareCheckpoint(out,'ef'.repeat(32));h.apply(action(one));const first=publication(h.publicationRecord()),two=h.prepareCheckpoint(out,'dd'.repeat(32));h.apply(action(two));const second=publication(h.publicationRecord());finish(h,2n);const successor=publication(h.publicationRecord());
 const actual={previous_publication_hex:hex(previous.bytes),first_epoch_hex:hex(encodeCanonical(one)),first_publication_hex:hex(first.bytes),second_epoch_hex:hex(encodeCanonical(two)),second_publication_hex:hex(second.bytes),successor_seal_hex:hex(encodeSeal(h.committed().seal)),successor_publication_hex:hex(successor.bytes)};
 assert.deepEqual(actual,JSON.parse(readFileSync(new URL('../fixtures/application-checkpoint-v3.json',import.meta.url))));
});

test('sealed sparse recovery retains the original prefix and matches Rust public bytes',async()=>{
 let h=committed();h.apply(action(h.prepareTransition(next,out,'cd'.repeat(32))));finish(h,2n);
 const predecessor=publication(h.publicationRecord());
 h.ingestOrdered(2n,10n,[{position:4n,payload_hex:'aa'},{position:8n,payload_hex:'bb'}],'bc'.repeat(32));
 h.seal(3n);h.advance(1);h.ingestOrdered(10n,12n,[{position:11n,payload_hex:'cc'}],'bd'.repeat(32));
 const before=h.snapshot();assert.throws(()=>h.prepareTransition(next,out,'ef'.repeat(32)),/boundary/);
 const recoveryIdentity={...next,rules_hash:'07'.repeat(32),schema_hash:'08'.repeat(32)};
 const e=h.prepareRecovery(recoveryIdentity,out,'ef'.repeat(32));
 assert.equal(e.version,4);assert.equal(e.source_cursor,2n);assert.equal(e.recovery.admitted_cursor,12n);
 const altered=structuredClone(action(e));altered.epoch.recovery.pending_root='ff'.repeat(32);rehash(altered.epoch);
 assert.throws(()=>h.apply(altered),/obligation/);assert.deepEqual(h.snapshot(),before);
 assert.throws(()=>h.apply(action(e),'before'),/commit/);assert.deepEqual(h.snapshot(),before);
 const stale=h.propose(action(e));assert.throws(()=>h.apply(action(e),'after'),/commit/);
 assert.throws(()=>h.commit(stale),/stale/);
 h=TimelineCoordinator.restore(h.snapshot(),sha256(h.snapshot()),toy);
 const committedRecovery=h.snapshot();h.apply(action(e));assert.deepEqual(h.snapshot(),committedRecovery);
 assert.equal(h.status().pending_inputs,3);assert.equal(h.status().retired_to,2n);
 assert.equal(h.status().ingest_head,12n);assert.equal(h.status().phase,'idle');
 const checkpoint=publication(h.publicationRecord());assert.equal(checkpoint.data.version,10);
 assert.throws(()=>h.seal(4n),/logical interval/);h.seal(3n);
 h.advance(1);h=TimelineCoordinator.restore(h.snapshot(),sha256(h.snapshot()),toy);
 h.advance(2);h.publish(h.status().ready_hash);
 assert.equal(h.status().retired_to,10n);assert.equal(h.status().pending_inputs,1);
 const successor=publication(h.publicationRecord());finish(h,4n);
 assert.equal(h.status().retired_to,12n);assert.equal(h.status().pending_inputs,0);
 const ordinary=h.prepareTransition({...recoveryIdentity,rules_hash:'09'.repeat(32)},out,'fe'.repeat(32));
 assert.equal(ordinary.version,2);h.apply(action(ordinary));
 const actual={predecessor_publication_hex:hex(predecessor.bytes),recovery_epoch_hex:hex(encodeCanonical(e)),
  recovery_publication_hex:hex(checkpoint.bytes),first_recovered_seal_hex:hex(encodeSeal(successor.data.head.seal)),
  first_recovered_publication_hex:hex(successor.bytes)};
 assert.deepEqual(actual,JSON.parse(readFileSync(new URL('../fixtures/recovery-epoch-v4.json',import.meta.url))));
 const prior=await ticket(predecessor),recovered=await ticket(checkpoint),first=await ticket(successor);
 const sequence=new PublicationSequence();sequence.accept(prior);sequence.accept(recovered);sequence.accept(first);
 await verifyRetainedPredecessor(predecessor.bytes,recovered);
 await verifyRetainedPredecessor(checkpoint.bytes,first);
});

test('unreserved sparse recovery retains the admitted inputs through restart and later arrivals',()=>{
 let h=committed();h.apply(action(h.prepareTransition(next,out,'cd'.repeat(32))));finish(h,2n);
 const predecessor=publication(h.publicationRecord()).bytes;
 h.ingestOrdered(2n,10n,[{position:4n,payload_hex:'aa'},{position:8n,payload_hex:'bb'}],'bc'.repeat(32));
 assert.equal(h.status().phase,'idle');
 const recoveryIdentity={...next,rules_hash:'07'.repeat(32),schema_hash:'08'.repeat(32)};
 const e=h.prepareRecovery(recoveryIdentity,out,'ef'.repeat(32));
 assert.equal(e.recovery.version,2);assert.equal(e.recovery.pending_count,2);assert.equal(e.recovery.reserved_seal,undefined);
 const before=h.snapshot(),tampered=structuredClone(action(e));tampered.epoch.recovery.pending_root='ff'.repeat(32);rehash(tampered.epoch);
 assert.throws(()=>h.apply(tampered),/obligation/);assert.deepEqual(h.snapshot(),before);
 h.apply(action(e));h=TimelineCoordinator.restore(h.snapshot(),sha256(h.snapshot()),toy);
 const recoveryPublication=publication(h.publicationRecord()).bytes;
 assert.equal(h.status().retired_to,2n);assert.equal(h.status().ingest_head,10n);
 assert.equal(h.status().pending_inputs,2);assert.notDeepEqual(publication(h.publicationRecord()).bytes,predecessor);
 h.ingestOrdered(10n,12n,[{position:11n,payload_hex:'cc'}],'bd'.repeat(32));
 h.seal(3n);const stage=decodeCanonical(h.snapshot()).journal.stage;
 assert.equal(stage.seal.source_to_exclusive,10n);assert.equal(stage.seal.input_root,e.recovery.pending_root);
 assert.equal(stage.inputs.length,2);
 h.advance(1);h=TimelineCoordinator.restore(h.snapshot(),sha256(h.snapshot()),toy);
 h.advance(2);h.publish(h.status().ready_hash);
 assert.equal(h.status().retired_to,10n);assert.equal(h.status().pending_inputs,1);
 const successor=publication(h.publicationRecord());
 assert.deepEqual({predecessor_publication_hex:hex(predecessor),recovery_epoch_hex:hex(encodeCanonical(e)),
  recovery_publication_hex:hex(recoveryPublication),first_recovered_seal_hex:hex(encodeSeal(successor.data.head.seal)),
  first_recovered_publication_hex:hex(successor.bytes)},
  JSON.parse(readFileSync(new URL('../fixtures/recovery-unreserved-v4.json',import.meta.url))));
});

test('v9 same-height conflicts and invalid certificate binding remain fatal',async()=>{
 const h=committed();h.apply(action(h.prepareTransition(next,out,'cd'.repeat(32))));h.apply(action(h.prepareCheckpoint(out,'ef'.repeat(32))));const p=publication(h.publicationRecord()),t=await ticket(p),sequence=new PublicationSequence();sequence.accept(t);
 const altered=structuredClone(p.data);altered.artifacts[0].length++;const bytes=encodeCanonical(altered),bad=await verifyPinnedPublication(bytes,sha256(bytes));assert.throws(()=>sequence.accept(bad),/same-height conflicting/);assert.equal(sequence.last,t);
 const policy={canister_id:'toy-canister',network:'pocketic-local',now_ns:1000n,max_age_ns:100n,max_future_ns:10n};
 await assert.rejects(verifyCertificatePublication(p.bytes,Uint8Array.of(1),policy,async()=>({canister_id:policy.canister_id,network:policy.network,certificate_time_ns:1000n,certified_data_hex:'00'.repeat(32)})),/root mismatch/);
});

test('context checkpoint acknowledges only a verified empty prefix, never queued source input',async()=>{
 const h=committed();h.apply(action(h.prepareTransition(next,out,'cd'.repeat(32))));const old=publication(h.publicationRecord());
 h.ingestOrdered(2n,9007199254741000n,[],'bc'.repeat(32));assert.throws(()=>h.prepareTransition({...next,config_hash:'08'.repeat(32)},out,'cd'.repeat(32)),/boundary/);
 const e=h.prepareCheckpoint(out,'ef'.repeat(32));assert.equal(e.source_cursor,9007199254741000n);assert.equal(e.logical_boundary,1n);assert.equal(e.predecessor.source_anchor,'ab'.repeat(32));
 h.apply(action(e));assert.equal(h.status().retired_to,9007199254741000n);const p=publication(h.publicationRecord()),t=await ticket(p);await verifyRetainedPredecessor(old.bytes,t);
 const sequence=new PublicationSequence();sequence.accept(await ticket(old));sequence.accept(t);
 h.ingestOrdered(9007199254741000n,9007199254741001n,[{position:9007199254741000n,payload_hex:'aa'}],'bd'.repeat(32));const saved=h.snapshot();assert.throws(()=>h.prepareCheckpoint(out,'ef'.repeat(32)),/boundary/);assert.deepEqual(h.snapshot(),saved);
});
