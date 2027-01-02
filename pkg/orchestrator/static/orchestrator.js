'use strict';
let setupGeneration=0;
let fieldSequence=0;
function field(labelText,control){const wrapper=node('div',undefined,'field'),label=node('label',labelText);control.id='field-'+(++fieldSequence);label.htmlFor=control.id;wrapper.append(label,control);return wrapper;}
function choice(values,value){const select=node('select');for(const v of values){const option=node('option',v);option.value=v;select.append(option);}if(value)select.value=value;return select;}
function input(type='text',value=''){const element=node('input');element.type=type;element.value=value;return element;}
async function refreshSetup(scope,current){
 const setupCurrent=++setupGeneration;
 const host=$('setup');host.replaceChildren(node('p','Loading scoped setup…'));
 try{
  const caps=await api('/api/capabilities?'+scopeQuery(scope));if(setupCurrent!==setupGeneration)return;
  host.replaceChildren();
  let context=null;try{context=await api('/api/environment?'+scopeQuery(scope));}catch(_){}if(setupCurrent!==setupGeneration)return;
  const environment=choice(['PRODUCTION','STAGING','DEVELOPMENT'],context?.environment),platform=choice(['EKS','GKE','AKS','OPENSHIFT','SELF_MANAGED','OTHER'],context?.platform),topology=choice(['UNKNOWN','SINGLE_ZONE','MULTI_ZONE','MULTI_REGION'],context?.topology),criticality=choice(['LOW','MEDIUM','HIGH','CRITICAL'],context?.criticality);
  const settings=node('div',undefined,'settings');settings.append(field('Environment',environment),field('Platform',platform),field('Topology',topology),field('Criticality',criticality));host.append(settings,node('p','Ownership and namespace access come from deployment configuration. Environment context does not grant access. Strict privacy excludes customer names, logs and free-text notes from central storage.','meta'));
  const save=node('button','Save environment context');save.type='button';save.disabled=!caps.includes('setup');save.addEventListener('click',async()=>{if(setupCurrent!==setupGeneration)return;save.disabled=true;try{await api('/api/environment?'+scopeQuery(scope),{method:'POST',body:JSON.stringify({scope,version:(context?.version||0)+1,environment:environment.value,platform:platform.value,topology:topology.value,criticality:criticality.value,dependencies:context?.dependencies||[],integrations:context?.integrations||[]})});if(setupCurrent===setupGeneration){status('Environment context saved.');await refreshSetup(scope,current);}}catch(e){if(setupCurrent===setupGeneration){status(e.message,true);save.disabled=false;}}});host.append(save);
  const agents=await api('/api/agents?'+scopeQuery(scope));if(setupCurrent!==setupGeneration)return;
  host.append(node('h3','Cluster agents'));
  for(const agent of agents){const row=node('div',undefined,'agent');row.append(node('span',`${agent.id} · ${agent.role} · generation ${agent.generation} · ${agent.revoked?'revoked':new Date(agent.expires_at)<new Date()?'expired':'credential active'}`,'tabular'));if(caps.includes('setup')){const revoke=node('button','Revoke');revoke.type='button';revoke.addEventListener('click',async()=>{if(setupCurrent!==setupGeneration)return;try{await api(`/api/agents/${encodeURIComponent(agent.id)}/revoke?`+scopeQuery(scope),{method:'POST',body:'{}'});if(setupCurrent===setupGeneration)await refreshSetup(scope,current);}catch(e){status(e.message,true);}});row.append(revoke);}host.append(row);}
  if(caps.includes('setup')){
   const id=input(),uid=input(),role=choice(['COLLECTOR','EXECUTOR']),issue=node('button','Issue one-use enrollment secret'),result=node('pre');issue.type='button';result.setAttribute('aria-live','polite');
   host.append(field('Agent ID',id),field('Expected Kubernetes cluster UID',uid),field('Agent role',role),issue,result,node('p','Install this one-use secret only for the matching agent role. It expires in 10 minutes. Execution requires its own enrolled credential and explicit enablement; a combined agent process can access both role credentials.','meta'));
   issue.addEventListener('click',async()=>{if(setupCurrent!==setupGeneration)return;issue.disabled=true;result.textContent='';try{const credential=await api('/api/agents/bootstrap?'+scopeQuery(scope),{method:'POST',body:JSON.stringify({agent_id:id.value,cluster_uid:uid.value,role:role.value})});if(setupCurrent===setupGeneration)result.textContent=credential.token;}catch(e){if(setupCurrent===setupGeneration)status(e.message,true);}finally{issue.disabled=false;}});
  }
 }catch(e){if(setupCurrent===setupGeneration)host.replaceChildren(node('p',e.message,'error'));}
}
async function refreshWorkflows(scope,id,current,items){
 const host=$('workflows');host.replaceChildren(node('h2','Recovery and owner-approved actions'));
 try{
  const caps=await api('/api/capabilities?'+scopeQuery(scope));if(current!==generation)return;
  const recoveryBox=node('div',undefined,'card');recoveryBox.append(node('h3','Sustained recovery'),node('p','Operation APPLIED records deletion acceptance. Recovery requires independent, complete health observations over the configured window.'));
  const assess=node('button','Check sustained recovery'),recoveryStatus=node('p');assess.type='button';assess.addEventListener('click',async()=>{if(current!==generation)return;assess.disabled=true;try{const result=await api(`/api/incidents/${encodeURIComponent(id)}/recovery?`+scopeQuery(scope),{method:'POST',body:'{}'});if(current===generation)recoveryStatus.textContent=`${result.status} · ${result.reason} · profile version ${result.profile_version}`;}catch(e){if(current===generation)recoveryStatus.textContent=e.message;}finally{assess.disabled=false;}});recoveryBox.append(assess,recoveryStatus);
  if(caps.includes('setup')){
   const healthyTargets=[...new Set(items.filter(v=>v.item.kind==='EVIDENCE'&&v.item.body.target?.kind==='Deployment').map(v=>v.item.body.resource_handle))];
   const target=choice(healthyTargets),save=node('button','Set recovery requirement');save.type='button';save.disabled=healthyTargets.length===0;recoveryBox.append(field('Required Deployment handle',target),save,node('small','Requires at least one ready replica, three complete samples, a 60-second window and no gap above 45 seconds.'));
   save.addEventListener('click',async()=>{if(current!==generation)return;save.disabled=true;try{let version=1;try{version=(await api('/api/recovery-profile?'+scopeQuery(scope))).version+1;}catch(_){}await api('/api/recovery-profile?'+scopeQuery(scope),{method:'POST',body:JSON.stringify({scope,id:'application-health',version,handles:[target.value],window_seconds:60,maximum_gap_seconds:45,minimum_samples:3,minimum_ready_replicas:1})});if(current===generation)recoveryStatus.textContent='Versioned recovery profile saved.';}catch(e){if(current===generation)recoveryStatus.textContent=e.message;}finally{save.disabled=false;}});
  }
  if(caps.includes('approve')){const close=node('button','Close after verified recovery');close.type='button';close.addEventListener('click',async()=>{if(current!==generation)return;try{await api(`/api/incidents/${encodeURIComponent(id)}/close?`+scopeQuery(scope),{method:'POST',body:'{}'});if(current===generation)await refresh();}catch(e){if(current===generation)recoveryStatus.textContent=e.message;}});recoveryBox.append(close);}
  host.append(recoveryBox);
  const agents=await api('/api/agents?'+scopeQuery(scope));if(current!==generation)return;
  const executors=agents.filter(a=>a.role==='EXECUTOR'&&!a.revoked&&new Date(a.expires_at)>new Date());
  if(caps.includes('investigate')){
   const targets=items.filter(v=>v.eligible&&v.item.kind==='EVIDENCE'&&v.item.body.target?.kind==='Pod'&&['CRASH_LOOP','POD_FAILED'].includes(v.item.body.code));
   const target=choice(targets.map(v=>v.item.id)),executor=choice(executors.map(a=>a.id)),propose=node('button','Propose one Pod replacement');propose.type='button';propose.disabled=!targets.length||!executors.length;
   const box=node('div',undefined,'card');box.append(node('h3','Propose mitigation'),node('p','The owning controller replaces one unhealthy Pod after explicit approval. Protected, static and standalone Pods are denied by the executor.'),field('Exact evidence item',target),field('Designated executor',executor),propose);host.append(box);
   propose.addEventListener('click',async()=>{if(current!==generation)return;const item=targets.find(v=>v.item.id===target.value)?.item;if(!item)return;propose.disabled=true;try{await api('/api/actions?'+scopeQuery(scope),{method:'POST',body:JSON.stringify({incident_id:id,kind:'REPLACE_POD',evidence:{id:item.id,version:item.version},evidence_hash:item.hash,executor_id:executor.value})});if(current===generation)await refreshWorkflows(scope,id,current,items);}catch(e){if(current===generation)status(e.message,true);}finally{propose.disabled=false;}});
  }
  const actions=await allPages('/api/actions?',scope);if(current!==generation)return;
  for(const action of actions.filter(a=>a.plan.incident_id===id)){
   const box=node('div',undefined,'card'),p=action.plan;box.append(node('h3',`${p.kind} · ${action.state}`),node('p',`Target ${p.resource_handle} · executor ${p.executor_id} · expires ${new Date(p.expires_at).toLocaleString()}`,'meta tabular'),node('pre',`Exact target commitment: ${p.target_commitment}\nApproval hash: ${action.hash}`));
   if(action.outcome_code)box.append(node('p',`Operation outcome: ${action.outcome_code}. Sustained recovery is assessed separately.`));
   if(caps.includes('approve')&&action.state==='PROPOSED'){
    const acknowledged=input('checkbox'),approve=node('button','Approve this exact action');approve.type='button';approve.disabled=true;box.append(field('I acknowledge deletion of this exact Pod and authorize its controller to replace it.',acknowledged),approve);acknowledged.addEventListener('change',()=>approve.disabled=!acknowledged.checked);approve.addEventListener('click',async()=>{if(current!==generation||!acknowledged.checked)return;approve.disabled=true;try{await api(`/api/actions/${encodeURIComponent(p.id)}/approve?`+scopeQuery(scope),{method:'POST',body:JSON.stringify({hash:action.hash})});if(current===generation)await refreshWorkflows(scope,id,current,items);}catch(e){if(current===generation)status(e.message,true);}});
   }
   if(caps.includes('approve')&&action.state==='SUBMITTED'){
    const acknowledged=input('checkbox'),reconcile=node('button','Record unresolved outcome');reconcile.type='button';
    const eligible=()=>Number.isFinite(Date.parse(action.submitted_at))&&Date.now()-Date.parse(action.submitted_at)>=120000;
    const update=()=>reconcile.disabled=!acknowledged.checked||!eligible();update();
    box.append(node('p','A missing receipt leaves the operation effect unknown. After at least 120 seconds, record AMBIGUOUS. No automatic retry is performed; review fresh evidence before proposing any new action.'),field('I acknowledge that this exact action may already have run.',acknowledged),reconcile);
    acknowledged.addEventListener('change',update);
    reconcile.addEventListener('click',async()=>{if(current!==generation||reconcile.disabled||!eligible())return;reconcile.disabled=true;try{await api(`/api/actions/${encodeURIComponent(p.id)}/reconcile?`+scopeQuery(scope),{method:'POST',body:JSON.stringify({hash:action.hash})});if(current===generation)await refreshWorkflows(scope,id,current,items);}catch(e){if(current===generation){status(e.message,true);update();}}});
   }
   if(action.reconciled_by)box.append(node('p',`Unresolved outcome recorded by ${action.reconciled_by}.`,'meta'));
   if(caps.includes('approve')&&['PROPOSED','APPROVED'].includes(action.state)){const cancel=node('button','Cancel action');cancel.type='button';cancel.addEventListener('click',async()=>{if(current!==generation)return;try{await api(`/api/actions/${encodeURIComponent(p.id)}/cancel?`+scopeQuery(scope),{method:'POST',body:'{}'});if(current===generation)await refreshWorkflows(scope,id,current,items);}catch(e){if(current===generation)status(e.message,true);}});box.append(cancel);}
   host.append(box);
  }
 }catch(e){if(current===generation)host.append(node('p',e.message+' Refresh before acting.','error'));}
}
async function allPages(path,scope){const result=[];let after='';for(let n=0;n<100;n++){const page=await api(path+scopeQuery(scope)+(after?'&after='+encodeURIComponent(after):''));result.push(...page);if(page.length<50)return result;const next=page[page.length-1].item?.id||page[page.length-1].plan?.id||page[page.length-1].case?.id||page[page.length-1].id;if(!next||next===after)throw new Error('Pagination unavailable');after=next;}throw new Error('Result limit reached; narrow the scope.');}
function addStewardReview(card,view,scope,id,current,caps){
 if(!caps.includes('adjudicate'))return;
 const item=view.item,panel=node('details');panel.append(node('summary','Steward review and adjudication'));
 const reason=choice(['UNRESOLVED','CONFIRMED','FACTUAL_ERROR','NOT_APPLICABLE','STALE']),save=node('button','Record attributed adjudication'),message=node('p');save.type='button';panel.append(field('Adjudication reason',reason),save,message);
 const history=node('div');panel.append(history);
 api(`/api/items/${encodeURIComponent(item.id)}/adjudications?`+scopeQuery(scope)+'&version='+item.version).then(events=>{if(current!==generation)return;events.forEach(e=>history.append(node('p',`${e.reason} · ${e.actor_id} · ${new Date(e.at).toLocaleString()}`,'tabular')));}).catch(()=>history.append(node('p','Review history unavailable.','error')));
 let requestKey=crypto.randomUUID();save.addEventListener('click',async()=>{if(current!==generation)return;save.disabled=true;try{await api('/api/adjudications?'+scopeQuery(scope),{method:'POST',body:JSON.stringify({item:{id:item.id,version:item.version},item_hash:item.hash,reason:reason.value,correction_evidence:[],idempotency_key:requestKey})});requestKey=crypto.randomUUID();if(current===generation){message.textContent='Adjudication recorded. Existing disputes remain quarantined.';await loadIncident(id,scope);}}catch(e){if(current===generation)message.textContent=e.message;}finally{save.disabled=false;}});
 if(item.kind==='CLAIM'&&item.body.assessment?.status==='HYPOTHESIS'&&view.eligible){
  const upstream=input('checkbox'),temporal=input('checkbox'),alternatives=input('checkbox'),evidence=node('div'),review=node('button','Publish independently corroborated claim');review.type='button';review.disabled=true;
  panel.append(field('I independently checked upstream causes.',upstream),field('I checked that the proposed cause preceded its effects.',temporal),field('I tested material alternatives and contradictions.',alternatives),node('p','Select current direct and discriminating evidence:'),evidence,review);
  let selected=[];const update=()=>review.disabled=!(upstream.checked&&temporal.checked&&alternatives.checked&&selected.length>=2);
  for(const control of [upstream,temporal,alternatives])control.addEventListener('change',update);
  api(`/api/incidents/${encodeURIComponent(id)}/items?`+scopeQuery(scope)).then(items=>{if(current!==generation)return;for(const v of items.filter(v=>v.eligible&&v.item.kind==='EVIDENCE')){const c=input('checkbox'),ref={id:v.item.id,version:v.item.version};c.addEventListener('change',()=>{selected=c.checked?[...selected,ref]:selected.filter(r=>r.id!==ref.id);update();});evidence.append(field(`${v.item.body.code} · ${v.item.body.resource_handle} · v${v.item.version}`,c));}}).catch(()=>evidence.append(node('p','Evidence unavailable','error')));
  review.addEventListener('click',async()=>{if(current!==generation||review.disabled)return;review.disabled=true;try{await api('/api/corroborations?'+scopeQuery(scope),{method:'POST',body:JSON.stringify({claim:{id:item.id,version:item.version},claim_hash:item.hash,evidence:selected,upstream_checked:upstream.checked,temporal_order_checked:temporal.checked,alternatives_tested:alternatives.checked})});if(current===generation)await loadIncident(id,scope);}catch(e){if(current===generation){message.textContent=e.message;update();}}});
 }
 if(caps.includes('review_knowledge')&&item.body.assessment?.status==='CORROBORATED'){
  const candidate=node('button','Check recovery and create golden candidate');candidate.type='button';panel.append(candidate,node('small','Publication requires a different steward and passing frozen evaluations.'));
  candidate.addEventListener('click',async()=>{if(current!==generation)return;candidate.disabled=true;try{const recovery=await api(`/api/incidents/${encodeURIComponent(id)}/recovery?`+scopeQuery(scope),{method:'POST',body:'{}'});if(recovery.status!=='RECOVERED')throw new Error('Sustained recovery has not been established.');await api('/api/golden-cases?'+scopeQuery(scope),{method:'POST',body:JSON.stringify({claim:{id:item.id,version:item.version},claim_hash:item.hash,recovery_id:recovery.id})});if(current===generation){message.textContent='Golden candidate created for independent publication review.';refreshLearning(scope,current);}}catch(e){if(current===generation)message.textContent=e.message;}finally{candidate.disabled=false;}});
 }
 card.append(panel);
}
let learningGeneration=0;
async function refreshLearning(scope,current){
 const request=++learningGeneration,host=$('learning');host.replaceChildren(node('h2','Reviewed knowledge and diagnostic quality'),node('p','Loading outcomes…'));
 try{
  const [report,cases,caps]=await Promise.all([api('/api/quality?'+scopeQuery(scope)),allPages('/api/golden-cases?',scope),api('/api/capabilities?'+scopeQuery(scope))]);if(request!==learningGeneration)return;
  host.replaceChildren(node('h2','Diagnostic quality · last 30 days'));const m=report.overall;
  const pct=n=>(100*n).toFixed(1)+'%';host.append(node('p',`${m.attempts} accepted attempts · ${m.reviewed} factually reviewed · ${pct(m.reviewed_coverage)} review coverage · ${m.provider_failures} provider failures · ${m.abstentions} abstentions · ${m.disputed} disputed reviews · ${m.invalidated} runs with invalidated lineage`,'tabular'));
  host.append(node('p',`${m.eligible_incidents} unique accepted incidents · ${m.reviewed_incidents} reviewed · ${m.corroborated_incidents} with independent causal corroboration. Verified diagnostic yield: ${m.verified_yield?pct(m.verified_yield.rate):'Unknown'}. Retries do not add successful incidents.`,'tabular'));
  host.append(node('p',m.correctness?`Reviewed factual correctness: ${pct(m.correctness.rate)} (95% Wilson interval ${pct(m.correctness.lower)}–${pct(m.correctness.upper)}).`:'Factual correctness: unknown. No conclusive factual reviews in this period.','notice tabular'),node('p','Unreviewed outcomes are not successes. Contextual non-applicability and stale applicability do not rewrite historical truth. Operation effects and observed recovery are counted separately.','meta'));
  const table=node('table'),header=node('tr');for(const label of ['Day / profile','Attempts','Reviewed','Correctness','Abstentions'])header.append(node('th',label));table.append(header);
  for(const c of report.cohorts){const row=node('tr');for(const value of [`${c.day} / ${c.profile_id} (${c.profile_version.slice(0,8)})`,c.metrics.attempts,c.metrics.reviewed,c.metrics.correctness?pct(c.metrics.correctness.rate):'Unknown',c.metrics.abstentions])row.append(node('td',String(value)));table.append(row);}host.append(table,node('p','Incidents with independently observed recovery states: '+JSON.stringify(report.incidents_with_recovery_status)),node('h2','Golden cases'));
  if(!cases.length)host.append(node('p','No reviewed golden cases. Engineers can review claims and create candidates after independent recovery.'));
  for(const view of cases){const g=view.case,box=node('div',undefined,'card');box.append(node('h3',`${g.cause_code} · ${g.state} · v${g.version}`),node('p',`${g.id} · created by ${g.created_by}${g.reviewed_by?' · reviewed by '+g.reviewed_by:''}`,'meta tabular'));if(!view.eligible)box.append(node('p','Source lineage is ineligible. This case cannot guide a new diagnosis.','notice'));if(g.evaluation?.version)box.append(node('p',`Evaluation ${g.evaluation.version}: ${g.evaluation.passed}/${g.evaluation.baseline_cases+g.evaluation.heldout_cases} fixed baseline and held-out checks passed.`,'tabular'));
   if(caps.includes('review_knowledge'))for(const [operation,label] of (g.state==='CANDIDATE'?[['PUBLISH','Evaluate and publish'],['RETIRE','Retire candidate']]:g.state==='ACTIVE'?[['RETIRE','Retire release']]:[])){const button=node('button',label);button.type='button';button.disabled=operation==='PUBLISH'&&(!view.eligible||g.created_by===actorID);button.addEventListener('click',async()=>{if(request!==learningGeneration)return;button.disabled=true;try{await api(`/api/golden-cases/${encodeURIComponent(g.id)}/review?`+scopeQuery(scope),{method:'POST',body:JSON.stringify({version:g.version,operation})});if(request===learningGeneration)await refreshLearning(scope,current);}catch(e){if(request===learningGeneration){status(e.message,true);button.disabled=false;}}});box.append(button);}host.append(box);
  }
 }catch(e){if(request===learningGeneration)host.replaceChildren(node('h2','Diagnostic quality'),node('p',e.message,'error'));}
}
let inboxGeneration=0;
function clearScopePanels(){setupGeneration++;learningGeneration++;inboxGeneration++;operationsGeneration++;for(const id of ['setup','learning','notifications','operations']){const el=$(id);if(el)el.replaceChildren();}if(typeof setNavBadge==='function')setNavBadge('nav-badge-approvals',0);}
async function refreshInbox(scope){
 const request=++inboxGeneration,host=$('notifications');host.replaceChildren(node('h2','Application notifications'));
 try{const [messages,caps,questions]=await Promise.all([allPages('/api/notifications?',scope),api('/api/capabilities?'+scopeQuery(scope)),allPages('/api/interactions?',scope)]);if(request!==inboxGeneration)return;if(!messages.length)host.append(node('p','No deliveries in this response. Owner destinations are registered in deployment configuration.'));
 const pendingQuestions=questions.filter(q=>q.status==='PENDING'&&new Date(q.expires_at)>new Date()).length;
 const pendingMessages=messages.filter(n=>!n.acknowledged_by).length;
 if(typeof setNavBadge==='function')setNavBadge('nav-badge-approvals',pendingQuestions+pendingMessages);
 const vocabulary={CHANGE_CONTEXT:['Was there a recent application change?',['RECENT_CHANGE','NO_KNOWN_CHANGE','UNKNOWN']],IMPACT:['Is the incident affecting users?',['USER_VISIBLE','INTERNAL_ONLY','UNKNOWN']],CONTINUE_DIAGNOSIS:['Should read-only diagnosis continue?',['CONTINUE','STOP','UNKNOWN']]};
 for(const q of questions){const definition=vocabulary[q.question];if(!definition)continue;const row=node('div',undefined,'card');row.append(node('h3','Clarification · '+q.status),node('p',definition[0]),node('p',`Incident ${q.incident_id} · request ${q.id} · version ${q.version} · expires ${new Date(q.expires_at).toLocaleString()}`,'meta tabular'));
  if(q.status==='ANSWERED')row.append(node('p',`${q.answer} · answered by ${q.actor_id}`));
  if(q.status==='PENDING'&&new Date(q.expires_at)>new Date()&&caps.includes('investigate')){const answer=choice(['',...definition[1]]),save=node('button','Submit clarification');save.type='button';save.disabled=true;answer.addEventListener('change',()=>save.disabled=!answer.value);row.append(field('Answer code',answer),save,node('small','This answer supplies diagnostic context. Action approval is a separate operation.'));save.addEventListener('click',async()=>{if(request!==inboxGeneration||!answer.value)return;save.disabled=true;try{await api(`/api/interactions/${encodeURIComponent(q.id)}/answer?`+scopeQuery(scope),{method:'POST',body:JSON.stringify({version:q.version,answer:answer.value})});if(request===inboxGeneration)await refreshInbox(scope);}catch(e){if(request===inboxGeneration)status(e.message,true);}});}host.append(row);}
 for(const n of messages){const row=node('div',undefined,'card');row.append(node('h3',`${n.kind} · ${n.state}`),node('p',`Incident ${n.incident_id} · route ${n.route_id} · attempts ${n.attempts}`,'meta tabular'));if(n.acknowledged_by)row.append(node('p','Acknowledged by '+n.acknowledged_by));else if(caps.includes('approve')){const ack=node('button','Acknowledge');ack.type='button';ack.addEventListener('click',async()=>{if(request!==inboxGeneration)return;ack.disabled=true;try{await api(`/api/notifications/${encodeURIComponent(n.id)}/acknowledge?`+scopeQuery(scope),{method:'POST',body:'{}'});if(request===inboxGeneration)await refreshInbox(scope);}catch(e){if(request===inboxGeneration)status(e.message,true);}});row.append(ack);}host.append(row);}
 }catch(e){if(request===inboxGeneration)host.append(node('p',e.message,'error'));}
}
async function refreshJobs(scope,id,current,caps,previouslyActive=false){
 if(current!==generation)return;
 try{const jobs=await api(`/api/incidents/${encodeURIComponent(id)}/jobs?`+scopeQuery(scope));if(current!==generation)return;const active=jobs.some(j=>['QUEUED','RUNNING'].includes(j.state)),host=$('jobs');host.replaceChildren();$('investigate').disabled=active;
 for(const job of jobs.slice(0,5)){const row=node('div',undefined,'agent');row.append(node('span',`${job.state} · ${job.profile_id} · requested by ${job.actor_id}`));if(caps.includes('investigate')&&['QUEUED','RUNNING'].includes(job.state)){const cancel=node('button','Cancel investigation');cancel.type='button';cancel.addEventListener('click',async()=>{if(current!==generation)return;cancel.disabled=true;try{await api(`/api/jobs/${encodeURIComponent(job.id)}/cancel?`+scopeQuery(scope),{method:'POST',body:'{}'});if(current===generation)await refreshJobs(scope,id,current,caps,true);}catch(e){if(current===generation)status(e.message,true);}});row.append(cancel);}host.append(row);}
 if(active)setTimeout(()=>refreshJobs(scope,id,current,caps,true),3000);else if(previouslyActive)await loadIncident(id,scope);
 }catch(e){if(current===generation)$('jobs').replaceChildren(node('p','Investigation status unavailable. Refresh before retrying.','error'));}
}

let operationsGeneration=0;
async function refreshOperations(scope){const request=++operationsGeneration,host=$('operations');host.replaceChildren(node('h2','Application operations'));try{const result=await api('/api/operations?'+scopeQuery(scope));if(request!==operationsGeneration)return;host.append(node('p',`Fresh observation versions: ${result.fresh_evidence} · quarantined items: ${result.quarantined_items}. Freshness alone does not establish eligibility or health.`,'tabular'));for(const name of ['agents','coverage','jobs','actions','notifications'])host.append(node('p',name+': '+JSON.stringify(result[name])));host.append(node('p',result.oldest_pending_seconds==null?'No pending notification backlog.':`Oldest pending delivery: ${Math.round(result.oldest_pending_seconds)} seconds.`,'tabular'));}catch(e){if(request===operationsGeneration)host.append(node('p','Operational state unavailable; do not infer healthy service.','error'));}}

/* Auto-Maintenance Settings & Status Controller */
const MAINT_DAYS=['su','mo','tu','we','th','fr','sa'];
const MAINT_DAY_LABELS={su:'Sun',mo:'Mon',tu:'Tue',we:'Wed',th:'Thu',fr:'Fri',sa:'Sat'};
const MAINT_DAY_ALIASES={su:'su',sun:'su',sunday:'su',mo:'mo',mon:'mo',monday:'mo',tu:'tu',tue:'tu',tuesday:'tu',we:'we',wed:'we',wednesday:'we',th:'th',thu:'th',thursday:'th',fr:'fr',fri:'fr',friday:'fr',sa:'sa',sat:'sa',saturday:'sa'};
const MAINT_GATES=[['require_vault_unsealed','maint-gate-vault'],['require_longhorn_ready','maint-gate-longhorn'],['require_cnpg_healthy','maint-gate-cnpg'],['require_nodes_ready','maint-gate-nodes'],['abort_on_critical_alerts','maint-gate-critical']];

let maintGeneration=0,maintLoaded=false,maintSubmitting=false,maintBound=false;
let maintSaved=null,maintDraft=null,maintOpenPR=null;

function isSafeHttpURL(raw){
 if(typeof raw!=='string'||!raw.trim())return false;
 try{const u=new URL(raw);return u.protocol==='https:'||u.protocol==='http:';}catch(_){return false;}
}
function parseClockMinutes(v){
 if(typeof v!=='string'||!/^([01]\d|2[0-3]):[0-5]\d$/.test(v))return null;
 return Number(v.slice(0,2))*60+Number(v.slice(3,5));
}
function windowDurationMinutes(start,end){
 const s=parseClockMinutes(start),e=parseClockMinutes(end);
 if(s===null||e===null)return null;
 return s===e?0:(e>s?e-s:(1440-s)+e);
}
function parseGoDurationMs(raw){
 if(typeof raw!=='string'||!raw.trim())return null;
 const s=raw.trim();
 if(s==='0')return 0;
 const re=/(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g,unitMs={ns:1e-6,us:1e-3,'µs':1e-3,ms:1,s:1e3,m:6e4,h:36e5};
 let total=0,pos=0,m;
 while((m=re.exec(s))!==null){if(m.index!==pos)return null;total+=Number(m[1])*unitMs[m[2]];pos=re.lastIndex;}
 return pos===s.length&&Number.isFinite(total)?total:null;
}
function normalizeDay(item){
 const l=String(item||'').trim().toLowerCase();
 return MAINT_DAY_ALIASES[l]||MAINT_DAY_ALIASES[l.slice(0,3)]||MAINT_DAY_ALIASES[l.slice(0,2)]||'';
}
function normalizeDays(list){
 if(!Array.isArray(list))list=typeof list==='string'&&list.trim()?list.split(','):[];
 const seen=new Set();
 for(const item of list){const code=normalizeDay(item);if(code)seen.add(code);}
 return MAINT_DAYS.filter(d=>seen.has(d));
}
function splitTimeWindow(raw,fbStart,fbEnd){
 if(typeof raw==='string'){
  const p=raw.split('-').map(s=>s.trim());
  if(p.length===2&&parseClockMinutes(p[0])!==null&&parseClockMinutes(p[1])!==null)return [p[0],p[1]];
 }
 return [fbStart,fbEnd];
}
function defaultMaintenanceSettings(){
 return {
  os_updates:{unattended_upgrades_enabled:true,auto_reboot_enabled:true,reboot_days:['su'],start_time:'02:00',end_time:'05:00',time_zone:'America/Los_Angeles',lock_release_delay:'30m'},
  k3s_upgrade:{enabled:true,channel:'patch',day:'su',start_time:'03:00',end_time:'05:00',concurrency:1,approval_mode:'pr'},
  safety_gates:{require_vault_unsealed:true,require_longhorn_ready:true,require_cnpg_healthy:true,require_nodes_ready:true,abort_on_critical_alerts:true}
 };
}
function cloneMaintenanceSettings(s){
 return {os_updates:{...s.os_updates,reboot_days:[...s.os_updates.reboot_days]},k3s_upgrade:{...s.k3s_upgrade},safety_gates:{...s.safety_gates}};
}
function normalizeMaintenanceSettings(raw){
 const base=defaultMaintenanceSettings();
 const body=raw&&typeof raw==='object'&&raw.settings&&typeof raw.settings==='object'?raw.settings:raw;
 if(!body||typeof body!=='object')return base;
 const os=body.os_updates||body.os||body.kured||{},k3s=body.k3s_upgrade||body.k3s||{},gates=body.safety_gates||body.gates||{};
 const b=(v,fb)=>typeof v==='boolean'?v:fb;
 const rawDay=k3s.day||(Array.isArray(k3s.days)?k3s.days[0]:'');
 const [kStart,kEnd]=splitTimeWindow(k3s.window,String(k3s.window_start??k3s.start_time??base.k3s_upgrade.start_time),String(k3s.window_end??k3s.end_time??base.k3s_upgrade.end_time));
 const conc=Number.isInteger(k3s.concurrency)&&k3s.concurrency>=1&&k3s.concurrency<=5?k3s.concurrency:1;
 return {
  os_updates:{
   unattended_upgrades_enabled:b(os.unattended_upgrades_enabled??os.auto_install_security_updates??os.unattended_upgrades,base.os_updates.unattended_upgrades_enabled),
   auto_reboot_enabled:b(os.auto_reboot_enabled??os.auto_reboot_on_cve??os.auto_reboot,base.os_updates.auto_reboot_enabled),
   reboot_days:normalizeDays(os.reboot_days??os.days??base.os_updates.reboot_days),
   start_time:String(os.start_time??os.window_start??base.os_updates.start_time),
   end_time:String(os.end_time??os.window_end??base.os_updates.end_time),
   time_zone:String(os.time_zone??os.timezone??base.os_updates.time_zone),
   lock_release_delay:String(os.lock_release_delay??os.lockReleaseDelay??os.cooldown??base.os_updates.lock_release_delay)
  },
  k3s_upgrade:{
   enabled:b(k3s.enabled??k3s.weekly_patch_upgrades,base.k3s_upgrade.enabled),
   channel:String(k3s.channel||'patch').toLowerCase()==='minor'?'minor':'patch',
   day:normalizeDay(rawDay)||base.k3s_upgrade.day,
   start_time:kStart,end_time:kEnd,concurrency:conc,
   approval_mode:String(k3s.approval_mode||k3s.approval||'pr').toLowerCase()==='auto_merge_patch_cve'?'auto_merge_patch_cve':'pr'
  },
  safety_gates:{
   require_vault_unsealed:b(gates.require_vault_unsealed,base.safety_gates.require_vault_unsealed),
   require_longhorn_ready:b(gates.require_longhorn_ready,base.safety_gates.require_longhorn_ready),
   require_cnpg_healthy:b(gates.require_cnpg_healthy,base.safety_gates.require_cnpg_healthy),
   require_nodes_ready:b(gates.require_nodes_ready,base.safety_gates.require_nodes_ready),
   abort_on_critical_alerts:b(gates.abort_on_critical_alerts??gates.abort_on_critical,base.safety_gates.abort_on_critical_alerts)
  }
 };
}
function buildMaintenancePayload(draft,dryRun=false){
 return {
  settings:{
   os_updates:{
    unattended_upgrades_enabled:Boolean(draft.os_updates.unattended_upgrades_enabled),
    auto_reboot_enabled:Boolean(draft.os_updates.auto_reboot_enabled),
    reboot_days:normalizeDays(draft.os_updates.reboot_days),
    start_time:draft.os_updates.start_time,end_time:draft.os_updates.end_time,
    time_zone:draft.os_updates.time_zone,lock_release_delay:draft.os_updates.lock_release_delay
   },
   k3s_upgrade:{
    enabled:Boolean(draft.k3s_upgrade.enabled),
    channel:draft.k3s_upgrade.channel==='minor'?'minor':'patch',
    day:normalizeDay(draft.k3s_upgrade.day)||'su',
    window:`${draft.k3s_upgrade.start_time}-${draft.k3s_upgrade.end_time}`,
    concurrency:Number.isInteger(draft.k3s_upgrade.concurrency)&&draft.k3s_upgrade.concurrency>=1?draft.k3s_upgrade.concurrency:1,
    approval_mode:draft.k3s_upgrade.approval_mode==='auto_merge_patch_cve'?'auto_merge_patch_cve':'pr'
   },
   safety_gates:{
    require_vault_unsealed:Boolean(draft.safety_gates.require_vault_unsealed),
    require_longhorn_ready:Boolean(draft.safety_gates.require_longhorn_ready),
    require_cnpg_healthy:Boolean(draft.safety_gates.require_cnpg_healthy),
    require_nodes_ready:Boolean(draft.safety_gates.require_nodes_ready),
    abort_on_critical_alerts:Boolean(draft.safety_gates.abort_on_critical_alerts)
   }
  },
  dry_run:Boolean(dryRun)
 };
}
function formatWindowSchedule(win,kind){
 if(!win||!win.enabled)return null;
 const prefix=win.active_now?'Active now · ':(win.day&&MAINT_DAY_LABELS[win.day]?MAINT_DAY_LABELS[win.day]+' ':'');
 if(win.local_start){
  const endTime=win.local_end&&win.local_end.length>=16?win.local_end.slice(11,16):'';
  const startLabel=win.local_start.length>=16?`${win.local_start.slice(0,16)}${endTime?'–'+endTime:''}`:win.local_start;
  return {label:`${prefix}${startLabel}`.trim(),kind,active:Boolean(win.active_now),ts:win.start_at?Date.parse(win.start_at):Infinity};
 }
 if(win.start_at){
  const d=new Date(win.start_at);
  return {label:`${prefix}${Number.isNaN(d.getTime())?win.start_at:d.toLocaleString()}`.trim(),kind,active:Boolean(win.active_now),ts:d.getTime()};
 }
 return null;
}
function normalizeMaintenanceStatus(raw){
 const empty={readiness:'unknown',summary:'',gateBadges:[],nextWindowLabel:'—',nextWindowTz:'',nodesPendingReboot:null,totalNodes:null,pendingRebootNodes:[],rebootDetail:'',k3sCurrentVersion:'',k3sLatestVersion:'',k3sPatchAvailable:false,k3sSkew:false};
 if(!raw||typeof raw!=='object')return empty;

 let readiness='unknown',summary='';
 const rObj=raw.readiness&&typeof raw.readiness==='object'?raw.readiness:null;
 if(rObj){
  const st=String(rObj.status||'').toLowerCase();
  readiness=st==='ready'||st==='ok'?'ready':st==='blocked'?'blocked':st==='degraded'?'degraded':typeof rObj.ready_for_maintenance==='boolean'?(rObj.ready_for_maintenance?'ready':'blocked'):'unknown';
  summary=String(rObj.summary||'');
 }else if(typeof raw.readiness==='string'){
  const st=raw.readiness.toLowerCase();
  readiness=st==='ready'||st==='ok'?'ready':st==='blocked'||st==='paused'?'blocked':st==='degraded'?'degraded':'unknown';
 }else if(typeof raw.ready==='boolean'){
  readiness=raw.ready?'ready':'blocked';
 }

 const gateBadges=[],seenCodes=new Set();
 const rawAlerts=Array.isArray(raw.blocking_alerts)?raw.blocking_alerts:Array.isArray(raw.active_alerts)?raw.active_alerts:[];
 for(const item of rawAlerts){
  const code=typeof item==='string'?item:String(item?.name||item?.alert||item?.code||'Alert');
  const detail=typeof item==='object'&&item?String(item.summary||item.message||''):'';
  if(code&&!seenCodes.has(code)){seenCodes.add(code);gateBadges.push({code,detail,tone:'alert'});}
 }
 if(Array.isArray(raw.safety_gates)){
  for(const g of raw.safety_gates){
   if(!g||!g.enabled||(g.status!=='fail'&&g.status!=='unknown'))continue;
   const code=String(g.label||g.id||'Gate');
   if(!seenCodes.has(code)){seenCodes.add(code);gateBadges.push({code,detail:String(g.detail||''),tone:g.status==='fail'?'alert':'warn'});}
  }
 }
 if(!gateBadges.length&&rObj&&Array.isArray(rObj.blocking_reasons)){
  for(const reason of rObj.blocking_reasons)if(reason)gateBadges.push({code:String(reason),detail:'',tone:readiness==='degraded'?'warn':'alert'});
 }
 if(rawAlerts.length>0&&readiness==='unknown')readiness='blocked';

 const nw=raw.next_window||raw.next_scheduled_window;
 let nextWindowLabel='—',nextWindowTz=String(raw.timezone||'');
 if(typeof nw==='string'&&nw.trim())nextWindowLabel=nw.trim();
 else if(nw&&typeof nw==='object'){
  nextWindowTz=String(nw.time_zone||nw.timezone||nextWindowTz);
  if(nw.os_reboot||nw.k3s_upgrade){
   const cands=[formatWindowSchedule(nw.os_reboot,'OS reboot'),formatWindowSchedule(nw.k3s_upgrade,'K3s upgrade')].filter(Boolean);
   cands.sort((a,b)=>(b.active-a.active)||(a.ts-b.ts));
   if(cands.length){nextWindowLabel=cands[0].label;nextWindowTz=`${cands[0].kind}${nextWindowTz?' · '+nextWindowTz:''}`;}
   else nextWindowLabel='Not scheduled';
  }else if(nw.label)nextWindowLabel=String(nw.label);
 }

 const nodeList=Array.isArray(raw.nodes)?raw.nodes:null;
 const totalNodes=nodeList?nodeList.length:(typeof raw.total_nodes==='number'?raw.total_nodes:null);
 const pendingFromNodes=nodeList?nodeList.filter(n=>n&&n.reboot_required).map(n=>String(n.name)):[];
 const nodesPendingReboot=typeof raw.kured?.nodes_pending_reboot==='number'?raw.kured.nodes_pending_reboot:(typeof raw.nodes_pending_reboot==='number'?raw.nodes_pending_reboot:(nodeList?pendingFromNodes.length:null));
 const pendingRebootNodes=pendingFromNodes.length?pendingFromNodes:(Array.isArray(raw.pending_reboot_nodes)?raw.pending_reboot_nodes.map(String):[]);
 const extraNotes=[];
 if(raw.kured?.nodes_rebooting>0)extraNotes.push(`${raw.kured.nodes_rebooting} rebooting`);
 if(raw.kured?.nodes_stuck_draining>0)extraNotes.push(`${raw.kured.nodes_stuck_draining} stuck draining`);

 const k3s=raw.k3s&&typeof raw.k3s==='object'?raw.k3s:{};
 const currentVer=String(k3s.min_version||(Array.isArray(k3s.current_versions)&&k3s.current_versions[0])||k3s.configured_version||k3s.current_version||raw.k3s_current_version||'');
 const latestVer=String(k3s.latest_version||raw.k3s_latest_version||raw.k3s_latest_patch_version||'');
 const patchAvail=typeof k3s.update_available==='boolean'?k3s.update_available:(typeof raw.k3s_patch_available==='boolean'?raw.k3s_patch_available:Boolean(currentVer&&latestVer&&currentVer!==latestVer));

 return {readiness,summary,gateBadges,nextWindowLabel,nextWindowTz,nodesPendingReboot,totalNodes,pendingRebootNodes,rebootDetail:extraNotes.join(' · '),k3sCurrentVersion:currentVer,k3sLatestVersion:latestVer,k3sPatchAvailable:patchAvail,k3sSkew:Boolean(k3s.version_skew)};
}
function countSettingsChanges(saved,draft){
 if(!saved||!draft)return 0;
 let count=0;
 const eqArr=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
 for(const k of ['unattended_upgrades_enabled','auto_reboot_enabled','start_time','end_time','time_zone','lock_release_delay'])if(saved.os_updates[k]!==draft.os_updates[k])count++;
 if(!eqArr(saved.os_updates.reboot_days,draft.os_updates.reboot_days))count++;
 for(const k of ['enabled','channel','day','start_time','end_time','concurrency','approval_mode'])if(saved.k3s_upgrade[k]!==draft.k3s_upgrade[k])count++;
 for(const [k] of MAINT_GATES)if(saved.safety_gates[k]!==draft.safety_gates[k])count++;
 return count;
}
function validateMaintenanceSettings(draft){
 const errors=[],warnings=[];
 if(!draft)return {errors:['Maintenance settings are not loaded yet.'],warnings};
 if(draft.os_updates.auto_reboot_enabled&&!draft.os_updates.reboot_days.length)errors.push('Select at least one maintenance day when OS auto-reboot is enabled.');
 const osDur=windowDurationMinutes(draft.os_updates.start_time,draft.os_updates.end_time);
 if(osDur===null)errors.push('Enter a valid OS reboot time window (24-hour HH:MM).');
 else if(osDur===0)errors.push('OS reboot window start and end times cannot be identical.');
 else if(osDur<30)errors.push('OS reboot window must be at least 30 minutes.');
 const tz=String(draft.os_updates.time_zone||'').trim();
 if(!tz||tz.toLowerCase()==='local')errors.push('Select a valid IANA timezone.');
 const delayMs=parseGoDurationMs(draft.os_updates.lock_release_delay);
 if(delayMs===null||delayMs<0||delayMs>4*3600*1000||delayMs%1000!==0)errors.push('Cooldown (lockReleaseDelay) must be a whole-second Go duration between 0s and 4h (e.g. 0s, 30m, 1h).');
 if(!MAINT_DAYS.includes(draft.k3s_upgrade.day))errors.push('Select a valid weekly day for K3s cluster upgrades.');
 const k3sDur=windowDurationMinutes(draft.k3s_upgrade.start_time,draft.k3s_upgrade.end_time);
 if(k3sDur===null)errors.push('Enter a valid K3s upgrade time window (24-hour HH:MM).');
 else if(k3sDur===0)errors.push('K3s upgrade window start and end times cannot be identical.');
 else if(k3sDur<30)errors.push('K3s upgrade window must be at least 30 minutes.');
 if(!Object.values(draft.safety_gates).some(Boolean))warnings.push('All safety gates are currently disabled. Automated drains will not pause for Vault, Longhorn, CNPG, node readiness, or critical alerts.');
 return {errors,warnings};
}
function maintenanceEndpoint(path,dryRun=false){
 const params=new URLSearchParams();
 if(typeof selectedScope!=='undefined'&&selectedScope){
  for(const key of ['organization_id','cluster_id','application_id'])if(selectedScope[key])params.set(key,selectedScope[key]);
 }
 if(dryRun)params.set('dry_run','true');
 const qs=params.toString();
 return qs?`${path}?${qs}`:path;
}
function maintAttr(el,name){
 if(!el)return '';
 if(typeof el.getAttribute==='function')return el.getAttribute(name)||'';
 const v=el.attributes?el.attributes[name]:'';
 return typeof v==='string'?v:(v&&typeof v.value==='string'?v.value:'');
}
function buttonChildren(container){
 if(!container)return [];
 if(typeof container.querySelectorAll==='function')return Array.from(container.querySelectorAll('button'));
 return (container.children||[]).filter(c=>c.tag==='button'||c.tagName==='BUTTON');
}
function ensureSelectOption(select,value){
 if(!select||!value)return;
 const opts=select.options?Array.from(select.options):(select.children||[]);
 if(!opts.some(o=>o.value===value)){const opt=node('option',value);opt.value=value;select.append(opt);}
 select.value=value;
}
function updatePatchSeriesLabel(version){
 const match=String(version||'').match(/v?(\d+\.\d+)\./);
 if(!match)return;
 for(const btn of buttonChildren($('maint-k3s-channel')))if(maintAttr(btn,'data-value')==='patch')btn.textContent=`Patch only (${match[1]}.x)`;
}
function renderOpenPRBanner(pr){
 const banner=$('maint-open-pr-banner');
 if(!banner)return;
 if(!pr||typeof pr!=='object'||(!pr.number&&!pr.url)){banner.hidden=true;banner.replaceChildren();return;}
 banner.hidden=false;banner.replaceChildren();
 const label=pr.number?`Active maintenance GitOps PR #${pr.number} is open`:'An active maintenance GitOps PR is open';
 banner.append(node('span',label+(pr.branch?` (${pr.branch})`:''),'tabular'));
 if(isSafeHttpURL(pr.url)){
  const link=node('a','View open PR','inline-link');
  link.href=pr.url;link.setAttribute('target','_blank');link.setAttribute('rel','noopener noreferrer');
  banner.append(link);
 }
}
function renderMaintenanceStatus(st,errorMsg=''){
 const pill=$('maint-readiness-pill'),badges=$('maint-gate-badges'),dot=$('nav-dot-maintenance');
 const nextWin=$('maint-next-window'),nextTz=$('maint-next-tz'),rebootCount=$('maint-reboot-count'),rebootNodes=$('maint-reboot-nodes');
 const k3sVersions=$('maint-k3s-versions'),k3sStatus=$('maint-k3s-status'),k3sMeta=$('maint-k3s-meta');
 if(errorMsg){
  if(pill){pill.textContent='Unavailable';pill.className='status-pill status-unknown';}
  if(dot){dot.className='rail-dot dot-unknown';dot.hidden=false;}
  if(badges)badges.replaceChildren(node('span',errorMsg,'meta error'));
  if(nextWin)nextWin.textContent='—';
  if(nextTz)nextTz.textContent='Status unavailable';
  if(rebootCount)rebootCount.textContent='— / —';
  if(rebootNodes)rebootNodes.textContent='Unable to query cluster nodes';
  if(k3sVersions)k3sVersions.textContent='—';
  if(k3sStatus){k3sStatus.textContent='Unavailable';k3sStatus.className='status-pill status-unknown';}
  return;
 }
 const pillMap={ready:['Ready','status-ready','dot-ready'],blocked:['Blocked','status-blocked','dot-blocked'],degraded:['Degraded','status-degraded','dot-unknown']};
 const [pillText,pillCls,dotCls]=pillMap[st.readiness]||['Unknown','status-unknown','dot-unknown'];
 if(pill){pill.textContent=pillText;pill.className='status-pill '+pillCls;}
 if(dot){dot.className='rail-dot '+dotCls;dot.hidden=false;}
 if(badges){
  badges.replaceChildren();
  if(st.gateBadges.length>0){
   for(const b of st.gateBadges){
    const chip=node('span',b.code,b.tone==='warn'?'gate-badge gate-badge-warn':'gate-badge gate-badge-alert');
    if(b.detail)chip.setAttribute('title',b.detail);
    badges.append(chip);
   }
  }else if(st.readiness==='ready')badges.append(node('span','All safety gates clear','gate-badge gate-badge-ok'));
  else badges.append(node('span',st.summary||'Readiness telemetry pending','meta'));
 }
 if(nextWin)nextWin.textContent=st.nextWindowLabel||'—';
 if(nextTz)nextTz.textContent=st.nextWindowTz||'Scheduled cluster window';
 if(rebootCount)rebootCount.textContent=st.nodesPendingReboot!==null&&st.totalNodes!==null?`${st.nodesPendingReboot} / ${st.totalNodes}`:'— / —';
 if(rebootNodes){
  const parts=[];
  if(st.pendingRebootNodes.length>0)parts.push('Pending: '+st.pendingRebootNodes.join(', '));
  else if(st.nodesPendingReboot===0)parts.push('All nodes up to date');
  if(st.rebootDetail)parts.push(st.rebootDetail);
  rebootNodes.textContent=parts.join(' · ')||'No pending reboot details';
 }
 if(k3sVersions){
  k3sVersions.textContent=st.k3sCurrentVersion&&st.k3sLatestVersion&&st.k3sCurrentVersion!==st.k3sLatestVersion?`${st.k3sCurrentVersion} → ${st.k3sLatestVersion}`:(st.k3sCurrentVersion||st.k3sLatestVersion||'—');
 }
 if(k3sStatus){
  if(st.k3sPatchAvailable){k3sStatus.textContent='Patch available';k3sStatus.className='status-pill status-update';}
  else if(st.k3sCurrentVersion){k3sStatus.textContent=st.k3sSkew?'Version skew':'Up to date';k3sStatus.className=st.k3sSkew?'status-pill status-degraded':'status-pill status-ready';}
  else{k3sStatus.textContent='—';k3sStatus.className='status-pill status-unknown';}
 }
 if(k3sMeta)k3sMeta.textContent=st.k3sCurrentVersion&&st.k3sLatestVersion?`Current ${st.k3sCurrentVersion} · Latest ${st.k3sLatestVersion}`:'Current vs latest patch';
 updatePatchSeriesLabel(st.k3sCurrentVersion);
}
function renderMaintenanceErrors(errors){
 const banner=$('maint-error-banner');
 if(!banner)return;
 if(!errors||!errors.length){banner.hidden=true;banner.replaceChildren();return;}
 banner.hidden=false;banner.replaceChildren();
 if(errors.length===1){banner.append(node('span',errors[0]));return;}
 banner.append(node('strong','Please resolve the following validation issues:'));
 const ul=node('ul');
 for(const msg of errors)ul.append(node('li',msg));
 banner.append(ul);
}
function renderMaintenanceWarnings(warnings){
 const banner=$('maint-warning-banner');
 if(!banner)return;
 if(!warnings||!warnings.length){banner.hidden=true;banner.replaceChildren();return;}
 banner.hidden=false;banner.replaceChildren(node('span',warnings.join(' ')));
}
function renderMaintenanceResult(kind,data){
 const panel=$('maint-result-panel');
 if(!panel)return;
 if(!kind||!data){panel.hidden=true;panel.replaceChildren();return;}
 panel.hidden=false;panel.className=kind==='pr'?'result-panel result-pr':'result-panel';panel.replaceChildren();
 const head=node('div',undefined,'result-header'),dismiss=node('button','Dismiss','secondary');
 dismiss.type='button';dismiss.addEventListener('click',()=>renderMaintenanceResult(null,null));
 if(kind==='pr'){
  if(data.changed===false){
   head.append(node('h3','No manifest changes needed','result-title'),dismiss);
   panel.append(head,node('p',String(data.summary||'Current cluster configuration already matches these settings.'),'meta'));
   return;
  }
  const pr=data.pr&&typeof data.pr==='object'?data.pr:data,prNum=pr.number||data.pr_number,verb=pr.updated?'updated':'created';
  head.append(node('h3',prNum?`GitOps Pull Request #${prNum} ${verb}`:`GitOps Pull Request ${verb}`,'result-title'),dismiss);
  panel.append(head);
  const metaParts=[];
  if(data.summary)metaParts.push(String(data.summary));
  if(pr.branch||data.branch)metaParts.push(`Branch: ${pr.branch||data.branch}`);
  if(pr.base_branch||data.base_branch)metaParts.push(`Base: ${pr.base_branch||data.base_branch}`);
  if(pr.draft)metaParts.push('Draft PR');
  if(metaParts.length)panel.append(node('p',metaParts.join(' · '),'meta tabular'));
  const rawURL=pr.url||data.pr_url||data.pull_request_url||'';
  if(isSafeHttpURL(rawURL)){
   const link=node('a','Open GitOps Pull Request','result-pr-link');
   link.href=rawURL;link.setAttribute('target','_blank');link.setAttribute('rel','noopener noreferrer');
   panel.append(link);
  }else if(rawURL){
   panel.append(node('p','Pull request URL returned with unsupported scheme and was not linked.','error'));
  }
  return;
 }
 head.append(node('h3','Dry-run GitOps diff preview','result-title'),dismiss);
 panel.append(head);
 const metaParts=[];
 if(data.summary)metaParts.push(String(data.summary));
 if(data.base_branch&&data.branch)metaParts.push(`${data.base_branch} ← ${data.branch}`);
 if(metaParts.length)panel.append(node('p',metaParts.join(' · '),'meta tabular'));
 const files=data.file_path?[data.file_path]:(Array.isArray(data.files)?data.files:Array.isArray(data.changed_files)?data.changed_files:[]);
 if(files.length){
  const list=node('div',undefined,'diff-files');
  for(const f of files)list.append(node('span',typeof f==='string'?f:String(f.path||f.name||''),'diff-file-chip'));
  panel.append(list);
 }
 const diffText=typeof data.diff==='string'?data.diff:(typeof data.patch==='string'?data.patch:JSON.stringify(data,null,2));
 panel.append(node('pre',diffText||'No manifest changes in this preview.'));
}
function syncMaintenanceSaveBar(){
 const bar=$('maint-save-bar'),text=$('maint-dirty-text'),discardBtn=$('maint-discard'),previewBtn=$('maint-preview'),applyBtn=$('maint-apply');
 const changes=maintLoaded?countSettingsChanges(maintSaved,maintDraft):0,dirty=changes>0;
 if(bar)bar.setAttribute('data-dirty',String(dirty));
 if(text)text.textContent=!maintLoaded?'Settings not loaded':maintSubmitting?'Submitting maintenance update…':dirty?`Unsaved changes (${changes} ${changes===1?'setting':'settings'} modified)`:'All changes saved';
 for(const btn of [discardBtn,previewBtn,applyBtn])if(btn)btn.disabled=!maintLoaded||!dirty||maintSubmitting;
}
function syncDayPills(id,selected,disabled){
 for(const btn of buttonChildren($(id))){btn.setAttribute('aria-pressed',String(selected.includes(maintAttr(btn,'data-day'))));btn.disabled=disabled;}
}
function syncSegmented(id,activeVal,disabled){
 for(const btn of buttonChildren($(id))){btn.setAttribute('aria-pressed',String(activeVal===maintAttr(btn,'data-value')));btn.disabled=disabled;}
}
function renderMaintenanceForm(){
 const draft=maintDraft||defaultMaintenanceSettings(),disabled=!maintLoaded||maintSubmitting;
 const setCheck=(id,val)=>{const el=$(id);if(el){el.checked=Boolean(val);el.disabled=disabled;}};
 const setInput=(id,val)=>{const el=$(id);if(el){el.value=val;el.disabled=disabled;}};
 setCheck('maint-os-auto-install',draft.os_updates.unattended_upgrades_enabled);
 setCheck('maint-os-auto-reboot',draft.os_updates.auto_reboot_enabled);
 setInput('maint-os-start',draft.os_updates.start_time);
 setInput('maint-os-end',draft.os_updates.end_time);
 const tz=$('maint-os-tz');if(tz){ensureSelectOption(tz,draft.os_updates.time_zone);tz.disabled=disabled;}
 const cooldown=$('maint-os-cooldown');if(cooldown){ensureSelectOption(cooldown,draft.os_updates.lock_release_delay);cooldown.disabled=disabled;}
 syncDayPills('maint-os-days',draft.os_updates.reboot_days,disabled);
 setCheck('maint-k3s-enabled',draft.k3s_upgrade.enabled);
 setInput('maint-k3s-start',draft.k3s_upgrade.start_time);
 setInput('maint-k3s-end',draft.k3s_upgrade.end_time);
 syncSegmented('maint-k3s-channel',draft.k3s_upgrade.channel,disabled);
 syncDayPills('maint-k3s-days',[draft.k3s_upgrade.day],disabled);
 syncSegmented('maint-k3s-approval',draft.k3s_upgrade.approval_mode,disabled);
 const concEl=$('maint-k3s-concurrency-text');
 if(concEl){const n=draft.k3s_upgrade.concurrency||1;concEl.textContent=n===1?'1 node at a time':`${n} nodes at a time`;}
 for(const [prop,id] of MAINT_GATES)setCheck(id,draft.safety_gates[prop]);
 renderMaintenanceWarnings(maintLoaded?validateMaintenanceSettings(draft).warnings:[]);
 syncMaintenanceSaveBar();
}
function mutateMaintenance(updater){
 if(!maintLoaded||maintSubmitting||!maintDraft)return;
 updater(maintDraft);renderMaintenanceErrors([]);renderMaintenanceResult(null,null);renderMaintenanceForm();
}
function extractApiValidationErrors(error){
 const data=error&&error.data,list=[];
 if(data&&typeof data==='object'){
  if(Array.isArray(data.validation_errors)&&data.validation_errors.length){
   for(const item of data.validation_errors){
    const msg=item&&item.field?`${item.field}: ${item.message}`:String(item?.message||item||'');
    if(msg&&!list.includes(msg))list.push(msg);
   }
   if(list.length)return list;
  }
  if(Array.isArray(data.errors))for(const item of data.errors){const msg=typeof item==='string'?item:item&&item.message?String(item.message):'';if(msg&&!list.includes(msg))list.push(msg);}
  if(Array.isArray(data.details))for(const item of data.details){const msg=String(item||'');if(msg&&!list.includes(msg))list.push(msg);}
  if(data.fields&&typeof data.fields==='object')for(const [k,v] of Object.entries(data.fields)){const msg=`${k}: ${v}`;if(!list.includes(msg))list.push(msg);}
 }
 if(error&&error.message&&!list.includes(error.message))list.unshift(error.message);
 return list.length?list:['Unable to apply maintenance settings.'];
}
async function submitMaintenance(dryRun){
 if(!maintLoaded||maintSubmitting||!maintDraft)return;
 if(countSettingsChanges(maintSaved,maintDraft)===0){status('No maintenance changes to submit.');return;}
 const {errors}=validateMaintenanceSettings(maintDraft);
 if(errors.length){renderMaintenanceErrors(errors);status('Fix maintenance validation errors before continuing.',true);return;}
 renderMaintenanceErrors([]);maintSubmitting=true;
 const previewBtn=$('maint-preview'),applyBtn=$('maint-apply');
 if(previewBtn&&dryRun)previewBtn.textContent='Previewing…';
 if(applyBtn&&!dryRun)applyBtn.textContent='Creating PR…';
 renderMaintenanceForm();
 status(dryRun?'Generating dry-run GitOps diff preview…':'Creating GitOps pull request for maintenance settings…');
 try{
  const result=await api(maintenanceEndpoint('/api/v1/maintenance/settings',dryRun),{method:'POST',body:JSON.stringify(buildMaintenancePayload(maintDraft,dryRun))});
  if(dryRun){
   renderMaintenanceResult('diff',result);
   status('Dry-run diff preview ready. Review changes before creating a GitOps PR.');
  }else{
   const savedNext=result&&result.settings?normalizeMaintenanceSettings(result.settings):cloneMaintenanceSettings(maintDraft);
   maintSaved=cloneMaintenanceSettings(savedNext);maintDraft=cloneMaintenanceSettings(savedNext);
   if(result&&result.pr){maintOpenPR=result.pr;renderOpenPRBanner(maintOpenPR);}
   renderMaintenanceResult('pr',result);
   status(result&&result.changed===false?'No maintenance manifest changes were required.':'GitOps pull request ready for auto-maintenance settings.');
  }
 }catch(error){
  renderMaintenanceErrors(extractApiValidationErrors(error));
  status(error.message||'Maintenance update failed.',true);
 }finally{
  maintSubmitting=false;
  if(previewBtn)previewBtn.textContent='Preview Diff';
  if(applyBtn)applyBtn.textContent='Create GitOps PR';
  renderMaintenanceForm();
 }
}
function resetMaintenanceState(message='Sign in to view cluster maintenance status and settings.'){
 maintGeneration++;maintLoaded=false;maintSubmitting=false;maintSaved=null;maintDraft=defaultMaintenanceSettings();maintOpenPR=null;
 renderMaintenanceStatus(null,message);renderMaintenanceErrors([]);renderMaintenanceWarnings([]);renderOpenPRBanner(null);renderMaintenanceResult(null,null);renderMaintenanceForm();
}
async function refreshMaintenance(options={}){
 initMaintenanceUI();
 if(maintSubmitting)return;
 const request=++maintGeneration;
 const preserveDirty=Boolean(options.preserveDirty)&&maintLoaded&&countSettingsChanges(maintSaved,maintDraft)>0;
 const [statusRes,settingsRes]=await Promise.all([
  api(maintenanceEndpoint('/api/v1/maintenance/status',false)).then(data=>({ok:true,data}),error=>({ok:false,error})),
  preserveDirty?Promise.resolve({skipped:true}):api(maintenanceEndpoint('/api/v1/maintenance/settings',false)).then(data=>({ok:true,data}),error=>({ok:false,error}))
 ]);
 if(request!==maintGeneration)return;
 if(statusRes.ok)renderMaintenanceStatus(normalizeMaintenanceStatus(statusRes.data));
 else renderMaintenanceStatus(null,statusRes.error?.message||'Maintenance status unavailable');
 if(!settingsRes.skipped){
  if(settingsRes.ok){
   const normalized=normalizeMaintenanceSettings(settingsRes.data);
   maintSaved=cloneMaintenanceSettings(normalized);maintDraft=cloneMaintenanceSettings(normalized);maintLoaded=true;
   maintOpenPR=settingsRes.data?.source?.open_pr||null;renderOpenPRBanner(maintOpenPR);
   if(settingsRes.data?.source?.configured_k3s_version)updatePatchSeriesLabel(settingsRes.data.source.configured_k3s_version);
   renderMaintenanceErrors([]);
  }else{
   maintLoaded=false;maintSaved=null;maintDraft=defaultMaintenanceSettings();maintOpenPR=null;
   renderOpenPRBanner(null);renderMaintenanceErrors([settingsRes.error?.message||'Unable to load maintenance settings.']);
  }
 }
 renderMaintenanceForm();
}
function initMaintenanceUI(){
 if(maintBound)return;
 const form=$('maint-form');
 if(!form)return;
 maintBound=true;
 form.addEventListener('submit',event=>{if(event&&typeof event.preventDefault==='function')event.preventDefault();submitMaintenance(false);});
 const bindToggle=(id,fn)=>{const el=$(id);if(el)el.addEventListener('change',()=>mutateMaintenance(d=>fn(d,Boolean(el.checked))));};
 const bindValue=(id,fn)=>{const el=$(id);if(el)el.addEventListener('change',()=>mutateMaintenance(d=>fn(d,el.value)));};
 for(const btn of buttonChildren($('maint-os-days'))){
  const day=maintAttr(btn,'data-day');
  if(day)btn.addEventListener('click',()=>mutateMaintenance(d=>{const s=new Set(d.os_updates.reboot_days);if(s.has(day))s.delete(day);else s.add(day);d.os_updates.reboot_days=normalizeDays(Array.from(s));}));
 }
 for(const btn of buttonChildren($('maint-k3s-days'))){
  const day=maintAttr(btn,'data-day');
  if(day)btn.addEventListener('click',()=>mutateMaintenance(d=>{d.k3s_upgrade.day=day;}));
 }
 const bindSegmented=(id,fn)=>{for(const btn of buttonChildren($(id))){const v=maintAttr(btn,'data-value');if(v)btn.addEventListener('click',()=>mutateMaintenance(d=>fn(d,v)));}};
 bindToggle('maint-os-auto-install',(d,v)=>{d.os_updates.unattended_upgrades_enabled=v;});
 bindToggle('maint-os-auto-reboot',(d,v)=>{d.os_updates.auto_reboot_enabled=v;});
 bindValue('maint-os-start',(d,v)=>{d.os_updates.start_time=v;});
 bindValue('maint-os-end',(d,v)=>{d.os_updates.end_time=v;});
 bindValue('maint-os-tz',(d,v)=>{d.os_updates.time_zone=v;});
 bindValue('maint-os-cooldown',(d,v)=>{d.os_updates.lock_release_delay=v;});
 bindToggle('maint-k3s-enabled',(d,v)=>{d.k3s_upgrade.enabled=v;});
 bindValue('maint-k3s-start',(d,v)=>{d.k3s_upgrade.start_time=v;});
 bindValue('maint-k3s-end',(d,v)=>{d.k3s_upgrade.end_time=v;});
 bindSegmented('maint-k3s-channel',(d,v)=>{d.k3s_upgrade.channel=v;});
 bindSegmented('maint-k3s-approval',(d,v)=>{d.k3s_upgrade.approval_mode=v;});
 for(const [prop,id] of MAINT_GATES)bindToggle(id,(d,v)=>{d.safety_gates[prop]=v;});
 const discard=$('maint-discard'),preview=$('maint-preview'),apply=$('maint-apply'),reload=$('maint-reload');
 if(discard)discard.addEventListener('click',()=>{if(!maintLoaded||maintSubmitting||!maintSaved)return;maintDraft=cloneMaintenanceSettings(maintSaved);renderMaintenanceErrors([]);renderMaintenanceResult(null,null);renderMaintenanceForm();status('Unsaved maintenance changes discarded.');});
 if(preview)preview.addEventListener('click',()=>submitMaintenance(true));
 if(apply)apply.addEventListener('click',()=>submitMaintenance(false));
 if(reload)reload.addEventListener('click',()=>refreshMaintenance({preserveDirty:true}));
 renderMaintenanceForm();
}
if(typeof document!=='undefined'&&typeof document.getElementById==='function')initMaintenanceUI();
