/** A2A Agent Card — TypeScript implementation. */
export class AgentCardConverter {
  ocpToA2A(rec: any) { return { name:rec.display_name, skills:(rec.domains||[]).flatMap((d:string)=>(rec.capabilities||[]).map((c:string)=>({id:`${d}/${c}`,tags:[d]}))), 'x-ocp':{agent_id:rec.agent_id,risk_tier:rec.risk_tier} }; }
  a2aToOCP(card: any) { return { display_name:card.name, domains:[...new Set((card.skills||[]).flatMap((s:any)=>s.tags||[]))], risk_tier:card['x-ocp']?.risk_tier||'limited' }; } }
