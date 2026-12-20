/**
 * Event-driven pub/sub. Port of sdk/python/ocp/ethics/events.py.
 *
 * Delivery model: a handler registered with `on(eventType, handler)` is invoked
 * exactly once per published event, provided at least one active subscription
 * matches; it receives the first matching subscription as second argument.
 * A failing handler is recorded in `handlerErrors` and never breaks `publish`
 * nor prevents other handlers from running.
 */
import { Obj, randomUUID } from './util';
import { utcNowTimestamp } from './constants';

export const DEFAULT_MAX_LOG = 10_000;

export interface OCPEvent {
  eventType: string;
  source: string;
  data: any;
  timestamp: string;
  eventId: string;
}

/** Build an event with a generated id and canonical timestamp. */
export function createEvent(eventType: string, source: string, data: Obj = {}): OCPEvent {
  return { eventType, source, data, timestamp: utcNowTimestamp(), eventId: `evt-${randomUUID()}` };
}

export class EventType {
  static readonly KNOWLEDGE_SHARED = 'knowledge.shared';
  static readonly TRUST_CHANGED = 'trust.changed';
  static readonly BOND_FORMED = 'bond.formed';
  static readonly BOND_REVOKED = 'bond.revoked';
  static readonly CASCADE_TRIGGERED = 'cascade.triggered';
  static readonly CASCADE = 'cascade.triggered';
  static readonly PUR_UPDATED = 'pur.updated';
  static readonly PUR = 'pur.updated';
  static readonly BOND = 'bond.formed';
  static readonly EVL_REJECTION = 'evl.rejection';
  static readonly DECOMMISSION = 'decommission.notice';
}

export interface Subscription {
  id: string;
  subscriber: string;
  eventTypes: string[];
  filters: Record<string, any>;
  /** Stored metadata only; EventBus never calls it. */
  webhookUrl: string;
  active: boolean;
}

export type EventHandler = (event: OCPEvent, subscription: Subscription) => unknown | Promise<unknown>;

export class EventBus {
  private subs = new Map<string, Subscription>();
  private handlers = new Map<string, EventHandler[]>();
  private log: OCPEvent[] = [];
  readonly handlerErrors: Array<[string, string]> = [];

  constructor(private readonly maxLog: number = DEFAULT_MAX_LOG) {}

  subscribe(subscriber: string, types: string[], filters: Record<string, any> = {}, webhookUrl = ''): Subscription {
    const s: Subscription = {
      id: `sub-${randomUUID()}`, subscriber, eventTypes: [...types], filters: { ...filters },
      webhookUrl, active: true,
    };
    this.subs.set(s.id, s);
    return s;
  }

  unsubscribe(id: string): void {
    const s = this.subs.get(id);
    if (s) {
      s.active = false;
      this.subs.delete(id);
    }
  }

  on(type: string, fn: EventHandler): void {
    const list = this.handlers.get(type) ?? [];
    list.push(fn);
    this.handlers.set(type, list);
  }

  private static matches(s: Subscription, e: OCPEvent): boolean {
    if (!s.active || !s.eventTypes.includes(e.eventType)) return false;
    const data = e.data && typeof e.data === 'object' && !Array.isArray(e.data) ? e.data : {};
    return Object.entries(s.filters).every(([k, v]) => Object.hasOwn(data, k) && data[k] === v);
  }

  async publish(event: OCPEvent): Promise<void> {
    this.log.push(event);
    if (this.log.length > this.maxLog) this.log.splice(0, this.log.length - this.maxLog);
    const matching = [...this.subs.values()].filter((s) => EventBus.matches(s, event));
    if (!matching.length) return;
    for (const fn of [...(this.handlers.get(event.eventType) ?? [])]) {
      try {
        await fn(event, matching[0]);
      } catch (e) {
        this.handlerErrors.push([event.eventId, String(e)]);
        if (this.handlerErrors.length > 1000) this.handlerErrors.shift();
      }
    }
  }

  getEvents(eventType?: string, limit = 100): OCPEvent[] {
    if (limit <= 0) return [];
    const evts = eventType ? this.log.filter((e) => e.eventType === eventType) : [...this.log];
    return evts.slice(-limit);
  }
}
