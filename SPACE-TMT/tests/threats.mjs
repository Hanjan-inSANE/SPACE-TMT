// The rules that relate paths, protections and stencils, on small diagrams.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {kbMatches,expandThreats} from '../web/kb_match.mjs';
const load=name=>JSON.parse(readFileSync(new URL('../web/kb/'+name+'.json',import.meta.url)));
const rows=Object.fromEntries(load('catalog').stencils.map(s=>[s.stencil_id,s]));
const catalog=load('threat_catalog'), records=catalog.threats, threats=expandThreats(catalog,rows);
const node=(id,stencilId,attrs={},more={})=>({id,name:id,stencilId,attrs:{...Object.fromEntries(rows[stencilId].fixed.map(k=>[k,rows[stencilId].attributes[k]])),...attrs},x:0,y:0,w:10,h:10,...more});
const flow=(id,source,target,stencilId,attrs={},more={})=>({id,name:id,source,target,stencilId,attrs,...more});
const run=(nodes,edges,list=threats)=>kbMatches({nodes,edges},rows,list);
const on=(hits,id)=>hits.filter(h=>h.instance.id===id).map(h=>h.threat.action+' '+h.status).sort();

// One action on one stencil is one threat, and every path names its techniques.
const seen=new Set();
for(const t of threats){
  const key=t.action+' '+t.target_stencil_ids[0];
  assert(!seen.has(key),key);seen.add(key);
  assert(t.conditions.length&&t.source_ttp_ids.length,t.name);
  for(const c of t.conditions)for(const e of c.evidence){
    assert.equal(e.length,3);assert(t.source_ttp_ids.includes(e[0])&&t.target_asset_ids.includes(e[1]));
  }
}
assert.equal(JSON.stringify(records),JSON.stringify(load('threat_catalog').threats),'Expansion changed the catalog');

// The protection of a stored file decides the status, and never hides an unstated risk.
const app=node('app','P.computing'), files=node('files','S.data_storage.repository',{representation:'file'});
const read=value=>flow('read','files','app','F.exchange.store_access',{operation:'read',...(value?{authorization:value}:{})});
assert.deepEqual(on(run([app,files],[read()]),'files').filter(x=>x.startsWith('discloses')),['discloses check']);
assert.deepEqual(on(run([app,files],[read('not_enforced')]),'files').filter(x=>x.startsWith('discloses')),['discloses open']);
assert.deepEqual(on(run([app,files],[read('enforced')]),'files').filter(x=>x.startsWith('discloses')),[]);
// Reading a store does not change it.
assert(!on(run([app,files],[read()]),'files').some(x=>x.startsWith('modifies')));
// The coarse store collects the threats of its kinds. An unconnected element has none.
const store=node('files','S.data_storage');
assert(on(run([app,store],[read()]),'files').includes('discloses check'));
assert.deepEqual(run([app,store],[]),[]);

// A stencil without a threat of the same action shares the threat of the related stencil.
const lone=rows['P.ground_station.beam_pattern_calibration'];
const shared=threats.filter(t=>t.covers?.some(c=>c.stencil===lone.stencil_id));
assert(shared.length&&shared.every(t=>lone.parents.includes(t.target_stencil_ids[0])));
const beam=run([node('ops','P.mission_operations_center',{}),node('beam',lone.stencil_id)],[flow('set','ops','beam','F.exchange')]).filter(h=>h.instance.id==='beam');
assert(beam.length&&beam.every(h=>shared.some(t=>t.threat_id===h.threat.threat_id)&&h.branches.every(b=>b.stencil_id===lone.stencil_id)));

// A narrower flow keeps the paths of the general exchange that fit it.
const byId=Object.fromEntries(threats.map(t=>[t.threat_id,t]));
const general=byId['information-disclosure-through-data-exchange'], command=byId['information-disclosure-through-control-command'];
const kept=command.conditions.filter(c=>c.via==='kind');
assert(kept.length&&kept.every(c=>c.owner===general.threat_id&&c.stencil_id==='F.exchange.command'));
assert(kept.length<general.conditions.length);
// The channel of a vehicle link says that it is a radio link, unless the medium is another one.
const sat={platform:'satellite'};
const gateway=node('gateway','P.ground_station',{deployment:'ground'}), cdh=node('cdh','P.command_and_data_handling',{...sat,deployment:'vehicle'});
const uplink=attrs=>flow('uplink','gateway','cdh','F.exchange.command',{...sat,path:'uplink',...attrs});
assert(on(run([gateway,cdh],[uplink()]),'uplink').some(x=>x.startsWith('disrupts')));
const jam=hits=>hits.some(h=>h.instance.id==='uplink'&&h.branches.some(b=>b.evidence.some(e=>e[0]==='SPARTA:EX-0016.01')));
assert(jam(run([gateway,cdh],[uplink()]))&&!jam(run([gateway,cdh],[uplink({medium:'optical'})])));

// Spacecraft techniques stay on the vehicle.
const names=(hits,id)=>new Set(hits.filter(h=>h.instance.id===id).flatMap(h=>h.branches.flatMap(b=>b.evidence.map(e=>e[0]))));
const pair=attrs=>run([node('one','P.computing.application_execution',attrs),node('two','P.computing')],[flow('f','two','one','F.exchange')]);
const space=hits=>[...names(hits,'one')].filter(x=>/^(SPARTA|SPACESHIELD|AERO):/.test(x)).length;
assert(space(pair({...sat,deployment:'vehicle'}))>space(pair({deployment:'ground'})));
assert.equal(space(pair({platform:'UAV'})),[...names(pair({platform:'UAV'}),'one')].filter(x=>/^(SPARTA|SPACESHIELD|AERO):/.test(x)).length);

// A function receives the threats of its system for flows that enter from outside the system.
const parts=[node('outside','P.networking'),node('left','P.command_and_data_handling.redundancy_analysis',{...sat},{parentNodeId:'system'}),
  node('right','P.command_and_data_handling.redundancy_analysis',{...sat},{parentNodeId:'system'})];
const inner=run(parts,[flow('in','outside','left','F.exchange'),flow('between','left','right','F.exchange')]);
assert(on(inner,'left').length>0);
assert(!inner.some(h=>h.instance.id==='right'&&h.branches.some(b=>b.via==='system')));

// A system takes the threats of the parts that it contains, and a part that it does not contain adds none.
const has=(hits,id,q)=>names(hits,id).has(q);
const modem=run([node('ops','P.mission_operations_center'),node('modem','P.communications',{deployment:'user_site'})],[flow('m','ops','modem','F.exchange')]);
assert(has(modem,'modem','ATTACK:T1529')&&has(modem,'modem','ATTACK:T1059'));
const heater=run([cdh,node('heater','P.thermal_control',{...sat})],[flow('h','cdh','heater','F.exchange.command',sat)]);
assert(!has(heater,'heater','ATTACK:T1529'));
// An entry into a trust domain reaches the systems that share its network, and no system outside it.
const site={id:'site',name:'site',stencilId:'B.trust_domain',x:200,y:0,w:600,h:300,attrs:{}};
const at=(id,sid,x,y=50)=>({...node(id,sid,{}),x,y,w:100,h:50});
const inside=[site,at('partner','E.partner_service',0),at('entry','P.networking',250),at('ops','P.mission_operations_center',400),at('far','P.mission_operations_center',1000)];
const entered=run(inside,[flow('a','partner','entry','F.exchange'),flow('b','entry','ops','F.exchange'),flow('c','ops','far','F.exchange')]);
assert(has(entered,'ops','ATTACK:T1199')&&!has(entered,'far','ATTACK:T1199'));
assert(!has(run(inside,[flow('b','entry','ops','F.exchange')]),'ops','ATTACK:T1199'));

// Several paths on one element are one finding. The status is open when any path is open.
const rule=(id,attributes,guards,extra={})=>({threat_id:id,target_stencil_ids:['P.computing'],conditions:[
  {anchor_role:'target',stencil_id:'P.computing',attributes,scope:{},graph:{},guards,evidence:[['Q','A','source text']],...extra}]});
const weak=[{on:'flow',key:'confidentiality',weak:'plaintext'}];
const two={...rule('two',{},[]),conditions:[...rule('x',{},[]).conditions,...rule('y',{},weak).conditions]};
const peers=[node('p','P.networking'),node('q','P.computing')];
const plain=run(peers,[flow('f','p','q','F.exchange',{confidentiality:'plaintext'})],[two]);
assert.equal(plain.length,1);assert.equal(plain[0].branches.length,2);assert.equal(plain[0].status,'open');assert.equal(plain[0].open.size,1);
const secret=run(peers,[flow('f','p','q','F.exchange',{confidentiality:'encrypted'})],[two]);
assert.equal(secret[0].branches.length,1);assert.equal(secret[0].status,'check');
// One protected flow does not protect a second one.
const mixed=run(peers,[flow('f','p','q','F.exchange',{confidentiality:'encrypted'}),flow('g','p','q','F.exchange',{confidentiality:'plaintext'})],[rule('one',{},weak)]);
assert.deepEqual([...mixed[0].flowIds],['g']);
assert.deepEqual(run(peers,[flow('f','p','q','F.exchange',{confidentiality:'encrypted'})],[rule('one',{},weak)]),[]);

// A function that runs as software takes the attacks that arrive in its input, from any flow.
const vias=(hits,id)=>new Set(hits.filter(h=>h.instance.id===id).flatMap(h=>h.branches.filter(b=>b.evidence.some(e=>e[0]==='CAPEC:CAPEC-126'||e[0]==='CAPEC:CAPEC-242')).map(b=>b.via)));
const service=node('share','P.computing.file_share_service'), reader=node('reader','P.computing.operator_interface');
const ask=flow('ask','reader','share','F.exchange'), open=(operation,attrs={})=>flow('open',operation==='read'?'files':'share',operation==='read'?'share':'files','F.exchange.store_access',{operation,...attrs});
assert(vias(run([reader,service],[ask]),'share').has('software')&&!vias(run([reader,service],[ask]),'share').has('access'));
// It takes an attack with a file path only when it opens the store. A check of the input closes it. Permission to open the store does not.
assert(has(run([reader,service,files],[ask,open('read')]),'share','CAPEC:CAPEC-126'));
assert(!has(run([reader,service,files],[ask,open('write')]),'share','CAPEC:CAPEC-126'));
assert(has(run([reader,service,files],[ask,open('read',{authorization:'enforced'})]),'share','CAPEC:CAPEC-126'));
const shares=value=>node('share','P.computing.file_share_service',{input_validation:value});
for(const id of ['CAPEC:CAPEC-126','CAPEC:CAPEC-242']){
  assert(has(run([reader,shares('not_validated'),files],[ask,open('read')]),'share',id));
  assert(!has(run([reader,shares('validated'),files],[ask,open('read')]),'share',id));
}
// A check of the input leaves the attacks that it cannot stop, such as a flood.
assert(has(run([reader,shares('validated'),files],[ask,open('read')]),'share','ATTACK:T1499.003'));
console.log('Paths, protections, vehicle scope and stencil hierarchy passed for '+threats.length+' threats.');
