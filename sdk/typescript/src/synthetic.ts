/** Synthetic Content — TypeScript implementation. */
export interface SyntheticLabel { isSynthetic: boolean; generationMethod: string; generatingAgent: string; generatedAt: string; watermarkId?: string; transformations?: string[]; }
export class SyntheticContentLabeler { createLabel(agentId: string, method: string): SyntheticLabel { return { isSynthetic:true, generationMethod:method, generatingAgent:agentId, generatedAt:new Date().toISOString() }; } }
