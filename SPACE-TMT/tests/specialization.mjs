// Exercise whole-catalog interactions, not just each branch in isolation.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {kbMatches} from '../web/kb_match.mjs';
const load=name=>JSON.parse(readFileSync(new URL('../web/kb/'+name+'.json',import.meta.url)));
const rows=Object.fromEntries(load('catalog').stencils.map(s=>[s.stencil_id,s]));
const threats=load('threat_catalog').threats;
const access='F.exchange.store_access';
const process={id:'client',stencilId:'P.computing',attrs:{}};
const edge=(id,store,op)=>({id,stencilId:access,
  source:op==='read'?store:'client',target:op==='read'?'client':store,
  attrs:{operation:op,authorization:'not_enforced'}});
const ids=hits=>hits.map(hit=>hit.threat.threat_id).sort();
for (const [role,attrs,details,op,parent,child] of [
  ['credential_storage',{}, {credential_kind:'access_token'},'read',
    'unauthorized-access-to-credential','unauthorized-access-to-access-token'],
  ['firmware',{}, {firmware_target:'system'},'write',
    'unauthorized-modification-of-firmware','unauthorized-modification-of-system-firmware'],
  ['configuration',{configuration_kind:'application_configuration'}, {representation:'file'},'write',
    'unauthorized-modification-of-application-configuration','unauthorized-modification-of-application-configuration-file']
]) {
  const store={id:'store',stencilId:'S.data_storage.'+role,attrs};
  const io=edge('io','store',op);
  const model={nodes:[process,store],edges:[io]};
  const run=()=>kbMatches(model,rows,threats);
  assert.deepEqual(ids(run()),[parent]);
  Object.assign(attrs,details);
  assert.deepEqual(ids(run()),[child]);
  const captured=run()[0].coveredThreats.find(r=>r.threat.threat_id===parent);
  assert(captured.threat.evidence.length);
  assert.deepEqual([...captured.flowIds],['io']);
  const reverse=structuredClone(model);
  [reverse.edges[0].source,reverse.edges[0].target]=[io.target,io.source];
  assert.deepEqual(kbMatches(reverse,rows,threats),[]);
  io.attrs.authorization='enforced';
  assert.deepEqual(run(),[]);
}

const store={id:'store',stencilId:'S.data_storage.configuration',
  attrs:{configuration_kind:'application_configuration',representation:'file'}};
const write=edge('write','store','write'), read=edge('read','store','read');
const model={nodes:[process,store],edges:[write,read]};
const rule=(id,attrs,op='write')=>({threat_id:id,family:'integrity',mechanism:'change',action:'write',
  conditions:[{anchor_role:op==='read'?'source':'target',stencil_id:store.stencilId,attributes:attrs,
    graph:{flow:access,flow_attrs:{operation:op,authorization:'not_enforced'}}}]});
const any=rule('any',{}), kind=rule('kind',{configuration_kind:'application_configuration'});
const file=rule('file',{representation:'file'}), exact=rule('exact',{...store.attrs});
// Change order at both levels in the predicate tree.
exact.conditions[0].graph={flow_attrs:{authorization:'not_enforced',operation:'write'},flow:access};
const run=(...rules)=>kbMatches(model,rows,rules);
const original=JSON.stringify([any,kind,file,exact]);
assert.deepEqual(ids(run(any,kind,file)),['file','kind']);
for (const rules of [[any,file,kind,exact],[exact,kind,file,any]]) {
  const hits=run(...rules);
  assert.deepEqual(ids(hits),['exact']);
  assert.deepEqual(ids(hits[0].coveredThreats),['any','file','kind']);
}
assert.equal(JSON.stringify([any,kind,file,exact]),original);
for (const difference of [{mechanism:'exposure'},{action:'read'},{family:'privacy'},
    {action_relation:'other'},{action:undefined}]) {
  assert.deepEqual(ids(run(any,{...exact,...difference})),['any','exact']);
}
// Equal and incomparable predicates are not strict refinements.
assert.deepEqual(ids(run(kind,{...kind,threat_id:'other'})),['kind','other']);
const joined=structuredClone(exact);
joined.conditions[0].after={flow:access,flow_attrs:{operation:'read'}};
assert.deepEqual(ids(run(any,joined)),['any','exact']);
// One branch is covered on the write, but the same rule still has a read witness.
const both={...any,conditions:[...any.conditions,...rule('also',{},'read').conditions]};
const pair=run(both,exact);
assert.deepEqual(ids(pair),['any','exact']);
assert.deepEqual([...pair[0].flowIds],['read']);
assert.deepEqual(pair[0].branches,[both.conditions[1]]);
assert.deepEqual([...pair[1].coveredThreats[0].flowIds],['write']);
// The related read does not by itself cover a missing check on the read operation.
const fallback={threat_id:'generic',fallback:'permission',conditions:[
  {anchor_role:'flow',stencil_id:access,attributes:{authorization:'not_enforced'},graph:{}}]};
const coverage=run({...joined,specific_for:'permission'},fallback);
assert.deepEqual(ids(coverage),['exact','generic']);
assert.equal(coverage[1].instance.id,'read');
assert.deepEqual([...coverage[0].flowIds],['write','read']);
assert.deepEqual([...coverage[0].coveredThreats[0].flowIds],['write']);
// Parallel writes must preserve both witnesses. Another store remains independent.
model.edges.push(edge('parallel','store','write'),edge('other-write','other','write'));
model.nodes.push({...store,id:'other',attrs:{}});
const many=run(any,exact);
assert.deepEqual(ids(many),['any','exact']);
assert.equal(many[0].instance.id,'other');
assert.deepEqual([...many[0].flowIds],['other-write']);
assert.deepEqual([...many[1].flowIds],['write','parallel']);
assert.deepEqual([...many[1].coveredThreats[0].flowIds],['write','parallel']);
console.log('Specialization, provenance, independent operations and parallel flows passed.');
