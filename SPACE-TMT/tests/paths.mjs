// Hand-built non-ICE fixtures independent of the catalog's conditions.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {kbMatches,expandThreats,trustIndex,diagramIssues} from '../web/kb_match.mjs';
const read = key => JSON.parse(readFileSync(new URL('../web/kb/'+key+'.json',import.meta.url)));
const rows = Object.fromEntries(read('catalog').stencils.map(r=>[r.stencil_id,r]));
const threats = expandThreats(read('threat_catalog').threats,rows);
const box=(id,x,w=350)=>({id,stencilId:'B.trust_domain',name:id,x,y:0,w,h:300,attrs:{}});
const node=(id,stencilId,x,attrs={},y=60)=>({id,stencilId,name:id,x,y,w:60,h:40,attrs});
const arc=(a,b,attrs={},stencilId='F.exchange')=>({id:a+'-'+b,source:a,target:b,name:a+' to '+b,stencilId,attrs});
const access=(a,b,operation)=>arc(a,b,{operation},'F.exchange.store_access');
const hits=(m,key)=>kbMatches(m,rows,threats).filter(h=>h.threat.threat_id===key);
// The flows on which a path of one published technique holds.
const reached=(m,id)=>kbMatches(m,rows,threats).filter(h=>h.kind==='edge'&&h.branches.some(b=>b.evidence?.some(e=>e[0]===id))).length;
const person=node('visitor','E.participant',20,{participant_type:'person'});
const app='P.computing.application_execution';
const zone=box('workspace',200);
const prefs=node('saved','S.data_storage.configuration',340,{configuration_kind:'application_configuration'});
const writer=node('panel','P.computing.operator_interface',220);
const reader=node('reader',app,470,{execution_role:'client'});
const settings={nodes:[person,writer,prefs,reader,zone],edges:[
  arc('visitor','panel',{operation:'set_value'},'F.exchange.management_request'),
  access('panel','saved','write'),access('saved','reader','read')]};
// Synthetic matcher contracts. They never enter the shipped attack library.
const key='test-joined-path';
threats.push({threat_id:key,conditions:[{
  anchor_role:'target',stencil_id:prefs.stencilId,attributes:{configuration_kind:'application_configuration'},
  graph:{flow:'F.exchange.store_access',flow_attrs:{operation:'write'},source_role:writer.stencilId},
  before:{flow:'F.exchange.management_request',source_kind:'EXTERNAL ENTITY',flow_attrs:{operation:'set_value'},boundary:true,crossing:'in'},
  after:{flow:'F.exchange.store_access',flow_attrs:{operation:'read'},target_role:app,target_attrs:{execution_role:'client'}}
}]});
threats.push({threat_id:'test-inbound-service',conditions:[{
  anchor_role:'target',stencil_id:app,attributes:{execution_role:'service',network_service:'present'},
  graph:{flow:'F.exchange',flow_attrs:{delivery:'network',service:'streaming'},boundary:true,crossing:'in'}
}]});
assert.equal(hits(settings,key)[0].flowIds.size,3);
const rule=threats.find(t=>t.threat_id===key).conditions[0];
for(const malformed of [{before:null},{after:{}},{befor:rule.before},{after:{flow:'P.computing'}}])
  assert.equal(kbMatches(settings,rows,[{conditions:[{...rule,...malformed}]}]).length,0);
// Authorization of the write decides whether the stored settings are exposed.
const settingsThreat='unauthorized-modification-of-configuration';
assert.equal(hits(settings,settingsThreat)[0].status,'check');
for(const [authorization,status] of [['enforced',undefined],['not_enforced','open']]){
  const m=structuredClone(settings);
  m.edges[1].attrs.authorization=authorization;
  assert.equal(hits(m,settingsThreat)[0]?.status,status);
}
for(const mutate of [
  m=>m.nodes.pop(),
  m=>m.nodes.push(box('overlap',300)),
  m=>{m.nodes[1].x=185},
  m=>{m.nodes[0].x=300},
  m=>{m.nodes[3].attrs.execution_role='service'},
  m=>{m.edges[0].attrs.operation='read_value'},
  m=>{m.nodes.push({...writer,id:'other'});m.edges[0].target='other'},
  m=>{m.nodes.push({...prefs,id:'copy'});m.edges[2].source='copy'},
  m=>{m.nodes[2].attrs.configuration_kind='system_configuration'},
  m=>{m.edges[1].attrs.operation='append'}
]){
  const m=structuredClone(settings);
  mutate(m);
  assert.equal(hits(m,key).length,0,String(mutate));
}
// An empty property is unknown, so the path stays one to check.
const unstated=structuredClone(settings);
delete unstated.nodes[3].attrs.execution_role;
assert.equal(hits(unstated,key)[0].status,'check');
const nested={nodes:[...settings.nodes,box('inner',210,90)],edges:settings.edges};
assert.deepEqual(trustIndex(nested,rows).crossings(nested.edges[0]).map(c=>c.direction),['in','in']);
assert.equal(hits(nested,key).length,1);
const bad=structuredClone(nested);
bad.nodes[1].x=185;
assert(diagramIssues(bad,rows).some(i=>i.id==='panel'));
assert.equal(trustIndex(bad,rows).crossings(bad.edges[0]),null);
// A transfer between independent domains exits one and enters the other.
const source=node('origin','P.computing',50);
const endpoint=node('receiver',app,450,{execution_role:'service',network_service:'present'});
const feed=arc('origin','receiver',{delivery:'network',service:'streaming',stream_content:'video'});
const video={nodes:[source,endpoint,box('live',0,180),box('viewer',390,180)],edges:[feed]};
assert.deepEqual(trustIndex(video,rows).crossings(feed),[
  {id:'live',direction:'out'},{id:'viewer',direction:'in'}]);
assert.deepEqual(hits(video,'test-inbound-service').map(h=>h.instance.id),['receiver']);
for(const change of [
  m=>{m.edges[0].target='origin';m.edges[0].source='receiver'},
  m=>{m.nodes[1].attrs.execution_role='client';delete m.nodes[1].attrs.network_service},
  m=>{m.edges[0].attrs.delivery='ipc'},
  m=>{m.nodes.splice(2,2,box('single',0,580))},
  m=>{m.nodes.splice(2,2,box('transit',200,100))}
]){
  const m=structuredClone(video);
  change(m);
  assert.equal(hits(m,'test-inbound-service').length,0,String(change));
}
// A wireless link is exposed in either direction. A trust perimeter is not an RF shield.
const rf={nodes:[node('station','E.partner_service',50),node('rx',
  'P.communications.transmission_and_reception',240,{deployment:'ground',carrier:'RF',transceiver_role:'receive'}),zone],
  edges:[arc('station','rx',{link_medium:'wireless',medium:'RF'})]};
const retired=JSON.parse(readFileSync(new URL('../build.json',import.meta.url))).retired || [];
const radioExpected=retired.includes('CAPEC:CAPEC-601')?0:1;
assert.equal(reached(rf,'CAPEC:CAPEC-601'),radioExpected);
for(const change of [
  m=>{m.nodes[1].attrs.transceiver_role='transmit'},
  m=>{m.edges[0].attrs.delivery='ipc'},
  m=>{m.edges[0].attrs={link_medium:'wired',medium:'electrical'}},
  m=>{m.edges[0].attrs={link_medium:'wireless',medium:'optical'}}
]){
  const m=structuredClone(rf);
  change(m);
  assert.equal(reached(m,'CAPEC:CAPEC-601'),0);
}
const radio=structuredClone(rf);
radio.nodes.pop();
assert.equal(reached(radio,'CAPEC:CAPEC-601'),radioExpected);
assert.equal(reached(radio,'CAPEC:CAPEC-604'),1); // the radio network may stay open
radio.edges[0].attrs.delivery='network';
radio.edges[0].attrs.radio_network='wifi';
assert.equal(reached(radio,'CAPEC:CAPEC-604'),1);
assert.equal(reached(radio,'CAPEC:CAPEC-605'),0);
const release={nodes:[writer,person,zone],edges:[arc('panel','visitor',{release_authorization:'not_enforced'},'F.exchange.data_release')]};
// The release flow shares the threat of the general exchange and adds its own protection.
const releaseThreat='unauthorized-use-of-data-exchange';
const state=m=>{
  const h=hits(m,releaseThreat)[0];
  return h?(h.branches.filter(b=>b.evidence.some(e=>e[0]==='CAPEC:CAPEC-180')).map(b=>h.open.has(b)?'open':'check').sort().at(-1)||null):null;
};
assert.equal(state(release),'open');
for(const [change,expected] of [
 [m=>{delete m.edges[0].attrs.release_authorization},'check'],
 [m=>{m.edges[0].attrs.release_authorization='enforced'},null]
]){
 const m=structuredClone(release);
 change(m);
 assert.equal(state(m),expected,String(change));
}
console.log('Independent path, missing-control, direction and trust-domain fixtures passed.');
