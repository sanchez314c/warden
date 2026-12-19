'use strict';
// Shared zod schemas: the single source of truth for every persisted/transported
// shape. Pure module — no electron imports, safe for node --test.
const { z } = require('zod');

const DISPOSITIONS = ['not-present', 'present-quiet', 'present-exposed', 'version-unknown'];
const CONFIDENCES = ['low', 'medium'];
const INTEL_KINDS = ['kev', 'nvd', 'x-post', 'headline'];

const IntelItemSchema = z.object({
  id: z.string().min(1),
  kind: z.enum(INTEL_KINDS),
  title: z.string(),
  vendor: z.string(),
  product: z.string(),
  summary: z.string(),
  requiredAction: z.string(),
  published: z.string(),
  sourceUrl: z.string(),
  ransomwareKnown: z.boolean(),
  productTokens: z.array(z.string()),
  degraded: z.boolean().optional(),
});

const ListenerSchema = z.object({
  proto: z.enum(['tcp', 'udp']),
  port: z.number().int().min(0).max(65535),
  bind: z.enum(['loopback', 'lan', 'any']),
  process: z.string().nullable(),
  pid: z.number().int().nullable(),
});

const PackageSchema = z.object({
  name: z.string(),
  version: z.string(),
  source: z.string(),
});

const InventorySchema = z.object({
  collectedAt: z.string(),
  platform: z.enum(['win32', 'linux', 'darwin']),
  hostname: z.string(),
  osName: z.string(),
  osVersion: z.string(),
  elevated: z.boolean(),
  listeners: z.array(ListenerSchema),
  packages: z.array(PackageSchema),
  modules: z.array(z.string()),
  notes: z.array(z.string()),
});

const WireEventSchema = z.object({
  id: z.string().min(1),
  ts: z.string(),
  proto: z.enum(['tcp', 'udp']),
  srcIp: z.string(),
  srcPort: z.number().int().min(0).max(65535),
  dstIp: z.string(),
  dstPort: z.number().int().min(0).max(65535),
  state: z.enum(['attempt', 'established', 'denied', 'closed']),
  process: z.string().nullable(),
  direction: z.literal('inbound'),
  locality: z.enum(['local', 'external']),
  source: z.enum(['conntrack', 'ufwlog', 'poll']),
});

const FindingSchema = z.object({
  intelId: z.string(),
  disposition: z.enum(DISPOSITIONS),
  confidence: z.enum(CONFIDENCES),
  why: z.string(),
  nextStep: z.string(),
});

const AlertSchema = z.object({
  id: z.string(),
  ts: z.string(),
  severity: z.enum(['watch', 'alert']),
  title: z.string(),
  detail: z.string(),
  signature: z.string(),
  count: z.number().int().min(1),
  seen: z.boolean(),
});

const BaselineSchema = z.object({
  createdAt: z.string().nullable(),
  expectedListeners: z.array(z.object({
    proto: z.enum(['tcp', 'udp']),
    port: z.number().int().min(0).max(65535),
    process: z.string().nullable(),
    bind: z.enum(['loopback', 'lan', 'any']),
  })),
  trustedPeers: z.array(z.object({
    ip: z.string(),
    local: z.boolean(),
    manual: z.boolean(),
  })),
});

const SettingsSchema = z.object({
  intelIntervalMin: z.number().min(5).max(1440),
  inventoryIntervalMin: z.number().min(2).max(1440),
  xPostsEnabled: z.boolean(),
  headlinesEnabled: z.boolean(),
  notifyOnWatch: z.boolean(),
  startAtLogin: z.boolean(),
  redactHostname: z.boolean(),
  nvdKeySet: z.boolean(),
  geoLite2Path: z.string(),
  paused: z.boolean(),
});

const SENSITIVE_PORTS = [
  22, 23, 25, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017, 9200,
];

module.exports = {
  IntelItemSchema, ListenerSchema, PackageSchema, InventorySchema, WireEventSchema,
  FindingSchema, AlertSchema, BaselineSchema, SettingsSchema,
  DISPOSITIONS, CONFIDENCES, INTEL_KINDS, SENSITIVE_PORTS,
};
