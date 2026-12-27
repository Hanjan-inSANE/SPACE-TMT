// Run with node examples/2-502-ice/verify.mjs from the editor directory.
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {diagramIssues,trustIndex,kbMatches,expandThreats,compareDecomposition} from '../../web/kb_match.mjs';

const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const catalog = read('../../web/kb/catalog.json');
const roles = Object.fromEntries(catalog.stencils.map(r => [r.stencil_id, r]));
const s = read('system.space.json'), f = read('function.space.json');
const threats=expandThreats(read('../../web/kb/threat_catalog.json').threats,roles);
const retiredRadioSource=read('../../build.json').retired?.includes('CAPEC:CAPEC-601');
// Parent number, ingress and egress, independent of drawing coordinates.
const zones={
  'BDE server':[1,8,8], 'BN server':[2,7,8], 'BN Ops Log':[11,2,1],
  'BDE phone':[3,3,2], 'BDE ATAK':[4,2,2], 'BDE NIPR client':[5,2,2], 'BDE radio':[6,2,2],
  'BN phone':[7,3,2], 'BN ATAK':[8,2,2], 'BN NIPR client':[9,2,2], 'BN radio':[10,2,2]
};
const kind = n => roles[n.stencilId].dfd_type;
const members = (m, type) => m.nodes.filter(n => kind(n) === type);
const index = a => new Map(a.map(v => [v.id, v]));
const inside = (n,b) => n.x >= b.x && n.y >= b.y && n.x+n.w <= b.x+b.w && n.y+n.h <= b.y+b.h;
const overlaps = (n,b) => n.x < b.x+b.w && n.y < b.y+b.h && n.x+n.w > b.x && n.y+n.h > b.y;
function verify(detail) {
  const systems = members(s,'PROCESS'), functions = members(detail,'PROCESS');
  const parents = index(systems), original = index(s.nodes), nodes = index(detail.nodes);
  const parent = n => n.parentNodeId ?? n.refParentNodeId;
  assert.equal(systems.length,11);
  assert.equal(functions.length,28);
  assert.equal(detail.decomposition.parentModel,s.name);
  assert.deepEqual(new Set(detail.decomposition.parentNodeIds), new Set(parents.keys()));
  for (const m of [s,detail]) {
    assert.equal(m.templateVersion,catalog.version);
    assert.deepEqual(diagramIssues(m,roles),[]);
    assert.equal(index([...m.nodes,...m.edges]).size,m.nodes.length+m.edges.length);
    assert.equal(members(m,'EXTERNAL ENTITY').length,14);
    assert.equal(members(m,'DATA STORE').length,6);
    for (const store of members(m,'DATA STORE')){
      const accesses=m.edges.filter(e=>[e.source,e.target].includes(store.id));
      assert.equal(accesses.length,2);
      const read=accesses.find(e=>e.source===store.id), write=accesses.find(e=>e.target===store.id);
      assert(accesses.every(e=>e.stencilId==='F.exchange.store_access'));
      assert.equal(read.attrs.operation,'read');
      const log=store.name.endsWith('transcripts'), audio=store.name.endsWith('recordings'), phone=store.name.endsWith('audio profile');
      assert.equal(write.attrs.operation,log?'append':'write');
      if(m===detail){
        assert.equal(store.stencilId,log||audio?'S.data_storage.repository':'S.data_storage.configuration');
        if(log||audio) assert.equal(store.attrs.stored_content,log?'digital_text':'digital_audio');
        else assert.equal(store.attrs.configuration_kind,phone?'application_configuration':'user_group');
        const coarse=original.get(store.refParentNodeId);
        assert.equal(coarse.stencilId,'S.data_storage');
        assert(roles[store.stencilId].parents.includes(coarse.stencilId));
        assert.equal(store.attrs.deployment,coarse.attrs.deployment);
        assert.match(nodes.get(read.target).name,log||audio?/Review console$/:phone?/Phone ICE client$/:/PTT distribution$/);
        assert.match(nodes.get(write.source).name,log||audio?/Record and transcribe$/:phone?/Audio setup$/:/Channel setup$/);
      }
    }
    assert.deepEqual(members(m,'TRUST BOUNDARY').map(n=>n.name).sort(),Object.keys(zones).sort());
    const trust=trustIndex(m,roles);
    assert.equal(m.edges.filter(e=>trust.crossings(e).length).length,49);
    assert.equal(m.edges.flatMap(e=>trust.crossings(e)).length,68);
    for(const n of m.nodes.filter(n=>kind(n)!=='TRUST BOUNDARY'))
      assert.equal(trust.membership.get(n.id).size,kind(n)==='EXTERNAL ENTITY'?0:1,n.name);
    for (const n of m.nodes) {
      assert(n.x>=0 && n.y>=0 && n.x+n.w<=2400 && n.y+n.h<=1700);
      if(kind(n)!=='TRUST BOUNDARY') {
        assert(m.edges.some(e=>e.source===n.id) && m.edges.some(e=>e.target===n.id));
      }
    }
  }
  for (const n of systems) {
    assert.deepEqual(compareDecomposition(s,n.id,detail,roles),[],n.name);
    assert.equal(roles[n.stencilId].level,'system');
    const children=functions.filter(c=>parent(c)===n.id);
    assert.equal(children.length,n.name.includes('ICE server')?4:n.name.endsWith('gov. phone')?3:2);
    for(const c of children){
      assert.equal(roles[c.stencilId].level,'function');
      assert(roles[c.stencilId].parents.includes(n.stencilId));
      assert.equal(c.attrs.deployment,n.attrs.deployment);
      assert.equal(c.name.split('.')[0],n.name.split('.')[0]);
    }
  }
  for(const n of detail.nodes.filter(n=>['EXTERNAL ENTITY','TRUST BOUNDARY'].includes(kind(n)))){
    const ref=original.get(n.refParentNodeId);
    for(const k of ['attrs','stencilId'])assert.deepEqual(n[k],ref[k]);
    if(kind(n)==='EXTERNAL ENTITY')assert.equal(n.name,ref.name);
  }
  const rest=index(s.edges);
  assert.equal(rest.size,61);
  assert.equal(detail.edges.length,81);
  for(const e of detail.edges){
    const a=parent(nodes.get(e.source)), b=parent(nodes.get(e.target));
    if(!e.refParentFlowId){
      assert(a===b && parents.has(a));
      continue;
    }
    const old=rest.get(e.refParentFlowId);
    assert(old,'Missing or repeated flow reference');
    assert.deepEqual([a,b],[old.source,old.target]);
    for(const key of ['attrs','stencilId','name'])assert.deepEqual(e[key],old[key]);
    rest.delete(old.id);
  }
  assert.equal(rest.size,0);
  for(const b of members(s,'TRUST BOUNDARY')){
    const c=detail.nodes.find(n=>n.refParentNodeId===b.id), server=systems.filter(n=>inside(n,b));
    assert.equal(server.length,1);
    const [num,ingress,egress]=zones[b.name];
    assert(server[0].name.startsWith(num+'.0 '));
    assert.equal(c.name,b.name);
    for(const [m,box] of [[s,b],[detail,c]]){
      const stores=members(m,'DATA STORE').filter(n=>inside(n,box));
      assert.equal(stores.length,num===11?2:[1,2,3,7].includes(num)?1:0);
      for(const store of stores) {
        const write=m.edges.find(e=>e.target===store.id);
        assert.equal(m===s?write.source:parent(nodes.get(write.source)),server[0].id);
      }
      for(const n of m.nodes.filter(n=>n!==box)){
        const expected=(m===s?n.id:parent(n))===server[0].id || stores.includes(n);
        assert.equal(inside(n,box),expected);
        assert.equal(overlaps(n,box),expected);
      }
    }
    const crossings=(m,box)=>{
      const map=index(m.nodes);
      return m.edges.flatMap(e=>{
        const from=inside(map.get(e.source),box), to=inside(map.get(e.target),box);
        return from===to ? [] : [(e.refParentFlowId??e.id)+(to?' in':' out')];
      }).sort();
    };
    const before=crossings(s,b);
    assert.equal(before.filter(x=>x.endsWith(' in')).length,ingress);
    assert.equal(before.filter(x=>x.endsWith(' out')).length,egress);
    assert.deepEqual(crossings(detail,c),before);
  }
}
verify(f);
for(const change of [
  m=>m.edges.pop(),
  m=>{const boxes=members(m,'TRUST BOUNDARY').filter(n=>n.name.endsWith('ATAK'));
    [boxes[0].refParentNodeId,boxes[1].refParentNodeId]=[boxes[1].refParentNodeId,boxes[0].refParentNodeId]},
  m=>{members(m,'DATA STORE').find(n=>n.name.endsWith('transcripts')).attrs.stored_content='digital_audio'},
  m=>{const e=m.edges.find(e=>e.refParentFlowId);[e.source,e.target]=[e.target,e.source]},
  m=>{m.edges.find(e=>e.refParentFlowId && e.attrs.radio_network==='wifi').attrs={}},
  m=>{members(m,'TRUST BOUNDARY')[1].w-=200},
  m=>{members(m,'PROCESS')[0].parentNodeId=members(s,'PROCESS').at(-1).id},
  m=>{members(m,'DATA STORE')[1].x=1700},
  m=>{m.edges.find(e=>e.attrs.operation==='read').attrs.operation='write'},
  m=>{members(m,'DATA STORE')[0].attrs.configuration_kind='system_configuration'},
  m=>{const a=m.edges.filter(e=>e.refParentFlowId);a[1].refParentFlowId=a[0].refParentFlowId}
]){
  const altered=structuredClone(f);
  change(altered);
  assert.throws(()=>verify(altered),String(change));
}
for (const m of [s,f]) {
  // The source drawing has 12 undirected links. Do not infer directions from its line colors.
  const peripherals={'BDE Upper TI':12,'BN Upper TI':13,'XVIII ABN Corps cloud':14};
  const coarse=index(s.nodes);
  const idFor=new Map(m.nodes.map(n=>{
    const ref=coarse.get(n.parentNodeId||n.refParentNodeId||n.id);
    return [n.id,peripherals[ref.name]||parseInt(ref.name.match(/^(\d+)\.0 /)?.[1])];
  }));
  const links=new Set();
  for(const e of m.edges){
    const pair=[idFor.get(e.source),idFor.get(e.target)].sort((a,b)=>a-b);
    if(pair.every(i=>i&&i!==11)&&pair[0]!==pair[1]) links.add(pair.join('-'));
  }
  assert.deepEqual(links,new Set(['1-2','1-3','1-4','1-5','1-6','1-12','1-14','2-7','2-8','2-9','2-10','2-13']));
  const matches=caseModel=>kbMatches(caseModel,roles,threats);
  // The radio techniques reach the 12 RF links. Wi-Fi and cellular techniques follow the stated radio network.
  const reached=(hs,id)=>new Set(hs.filter(h=>h.kind==='edge'&&h.branches.some(b=>b.evidence.some(x=>x[0]===id))).map(h=>h.instance.id));
  const radio=m.edges.filter(e=>e.attrs.medium==='RF');
  const ids=list=>new Set(list.map(e=>e.id));
  const baseline=matches(m);
  assert.equal(radio.length,12);
  if (!retiredRadioSource) assert.deepEqual(reached(baseline,'CAPEC:CAPEC-601'),ids(radio));
  assert.deepEqual(reached(baseline,'CAPEC:CAPEC-604'),ids(radio.filter(e=>[undefined,'wifi'].includes(e.attrs.radio_network))));
  // Every finding rests on a technique, and the drawing states no protection, so nothing is confirmed as unprotected.
  assert(baseline.every(h=>h.branches.length&&h.status==='check'));
  // A stated protection removes paths and never adds one. A stated absence marks the threat as unprotected.
  const summary=hs=>hs.map(h=>h.threat.threat_id+' '+h.instance.id).sort();
  const paths=hs=>new Set(hs.flatMap(h=>h.branches.map(b=>h.threat.threat_id+' '+h.instance.id+' '+JSON.stringify(b))));
  const checks=m.edges.flatMap(e=>['authorization','release_authorization']
    .filter(k=>roles[e.stencilId].attributes[k]).map(k=>[e.id,k]));
  assert.equal(checks.length,17);
  const before=paths(baseline);
  for(const [id,k] of checks){
    const clone=structuredClone(m),op=clone.edges.find(e=>e.id===id);
    assert(!Object.hasOwn(op.attrs,k));
    op.attrs[k]='enforced';
    const closed=paths(matches(clone));
    assert(closed.size<before.size&&closed.isSubsetOf(before),op.name);
    op.attrs[k]='not_enforced';
    assert.deepEqual(diagramIssues(clone,roles),[]);
    const changed=matches(clone), open=changed.filter(h=>h.status==='open');
    assert.deepEqual(summary(changed),summary(baseline));
    assert(open.length&&open.every(h=>h.flowIds.has(id)),op.name);
  }
  const counts=model=>{
    assert.deepEqual(diagramIssues(model,roles),[]);
    const h=kbMatches(model,roles,threats);
    return [new Set(h.map(x=>x.threat.threat_id)).size,h.length];
  };
  console.log(m.name,'[threats, findings]',counts(m),'All 17 authorization transitions verified.');
  const optional=new Set(m.nodes.filter(n=>/^11\.|^BN (Ops Log|voice recordings|channel transcripts|log reviewer)/.test(n.name)).map(n=>n.id));
  const noLog=structuredClone({nodes:m.nodes.filter(n=>!optional.has(n.id)),
    edges:m.edges.filter(e=>!optional.has(e.source)&&!optional.has(e.target))});
  const unspecified=structuredClone(noLog);
  for(const e of unspecified.edges) if(e.attrs.radio_network==='wifi'){
    for(const k of ['radio_network','link_medium','medium']) delete e.attrs[k];
  }
  assert(counts(noLog)[1]<baseline.length&&counts(unspecified)[1]<=counts(noLog)[1]);
  console.log('Without Ops Log [threats, findings]',counts(noLog),'also without assumed Wi-Fi',counts(unspecified));
}
const duplicate=structuredClone(f);
for(const mutation of [
  m=>m.decomposition.parentNodeIds.pop(),
  m=>{m.edges.find(e=>e.name==='Review results').name='Unrelated output'},
  m=>{m.nodes.find(n=>n.name==='BN log reviewer').attrs.participant_type='non_person_entity'},
  m=>{m.nodes.find(n=>n.name==='BN log reviewer').refParentNodeId='unknown'}
]){
  const broken=structuredClone(f);
  mutation(broken);
  assert(compareDecomposition(s,members(s,'PROCESS')[0].id,broken,roles).length>0);
}
const boxes=members(duplicate,'TRUST BOUNDARY');
boxes[1].refParentNodeId=boxes[0].refParentNodeId;
assert(compareDecomposition(s,members(s,'PROCESS')[0].id,duplicate,roles).some(x=>x.includes('repeated trust domain')));
console.log('PASS: 11 processes, 28 functions, 14 external roles, 6 stores, 11 trust domains, 61 preserved flows, 20 internal flows, 11 invalid variants rejected');
