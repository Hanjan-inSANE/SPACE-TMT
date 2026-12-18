// Hand-built non-ICE fixtures independent of the catalog's conditions.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {kbMatches,trustIndex,diagramIssues} from '../web/kb_match.mjs';
const read = key => JSON.parse(readFileSync(new URL('../web/kb/'+key+'.json',import.meta.url)));
const rows = Object.fromEntries(read('catalog').stencils.map(r=>[r.stencil_id,r]));
const threats = read('threat_catalog').threats;
const box=(id,x,w=350)=>({id,stencilId:'B.trust_domain',name:id,x,y:0,w,h:300,attrs:{}});
const node=(id,stencilId,x,attrs={},y=60)=>({id,stencilId,name:id,x,y,w:60,h:40,attrs});
const arc=(a,b,attrs={},stencilId='F.exchange')=>({id:a+'-'+b,source:a,target:b,name:a+' to '+b,stencilId,attrs});
const access=(a,b,operation)=>arc(a,b,{operation},'F.exchange.store_access');
const hits=(m,key)=>kbMatches(m,rows,threats).filter(h=>h.threat.threat_id===key);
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
assert.equal(hits(settings,'unauthorized-modification-of-application-configuration').length,0);
for(const [authorization,n] of [['enforced',0],['not_enforced',1]]){
  const m=structuredClone(settings);
  m.edges[1].attrs.authorization=authorization;
  assert.equal(hits(m,'unauthorized-modification-of-application-configuration').length,n);
}
for(const mutate of [
  m=>m.nodes.pop(),
  m=>m.nodes.push(box('overlap',300)),
  m=>{m.nodes[1].x=185},
  m=>{m.nodes[0].x=300},
  m=>{m.nodes[3].attrs.execution_role='service'},
  m=>{delete m.nodes[3].attrs.execution_role},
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
assert.equal(hits(video,'unrestricted-public-network-traffic-network-traffic').length,0);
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
assert.equal(hits(rf,'radio-link-interference').length,radioExpected);
for(const change of [
  m=>{m.nodes[1].attrs.transceiver_role='transmit'},
  m=>{m.edges[0].attrs.delivery='ipc'},
  m=>{m.edges[0].attrs={link_medium:'wired',medium:'electrical'}},
  m=>{delete m.edges[0].attrs.medium}
]){
  const m=structuredClone(rf);
  change(m);
  assert.equal(hits(m,'radio-link-interference').length,0);
}
const radio=structuredClone(rf);
radio.nodes.pop();
assert.equal(hits(radio,'radio-link-interference').length,radioExpected);
radio.edges[0].attrs.delivery='network';
radio.edges[0].attrs.radio_network='wifi';
assert.equal(hits(radio,'wi-fi-interference').length,1);
assert.equal(hits(radio,'radio-link-interference').length,0);
const release={nodes:[writer,person,zone],edges:[arc('panel','visitor',{release_authorization:'not_enforced'},'F.exchange.data_release')]};
assert.equal(hits(release,'unchecked-operation').length,1);
for(const change of [
 m=>m.nodes.pop(),m=>{m.nodes[1].x=320},m=>{m.edges[0].attrs.release_authorization='enforced'},
 m=>{delete m.edges[0].attrs.release_authorization},
 m=>{m.edges[0].source='visitor';m.edges[0].target='panel'}
]){
 const m=structuredClone(release);
 change(m);
 assert.equal(hits(m,'unchecked-operation').length,0);
}
console.log('Independent path, missing-control, direction and trust-domain fixtures passed.');
