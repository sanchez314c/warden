'use strict';
// IPC payload validators: every channel's argument is parsed with zod in the main
// process; anything malformed never reaches the app logic or the renderer.
const { z } = require('zod');
const { SettingsSchema, WireEventSchema, ListenerSchema } = require('./schemas');

const SaveSettingsSchema = SettingsSchema.partial().strict();

const RunNowSchema = z.enum(['intel.pull', 'host.inventory', 'x.posts', 'headlines']);

const OpenLinkSchema = z.object({
  url: z.string().url().max(2048).refine((u) => u.startsWith('https://'), 'https only'),
  intelId: z.string().min(1).max(512),
});

const BaselineAddListenerSchema = z.object({ kind: z.literal('listener'), data: ListenerSchema });
const BaselineAddPeerSchema = z.object({
  kind: z.literal('peer'),
  data: z.object({ ip: z.string().min(3).max(64), local: z.boolean(), manual: z.boolean() }),
});
const BaselineAddSchema = z.union([BaselineAddListenerSchema, BaselineAddPeerSchema]);

const BaselineRemoveSchema = z.object({
  kind: z.enum(['listener', 'peer']),
  key: z.string().min(1).max(64),
});

const MarkRecentNormalSchema = z.object({}).strict();

const ReplayFixtureSchema = z.object({
  events: z.array(WireEventSchema).min(1).max(64),
}).strict();

module.exports = {
  SaveSettingsSchema, RunNowSchema, OpenLinkSchema,
  BaselineAddSchema, BaselineRemoveSchema, MarkRecentNormalSchema, ReplayFixtureSchema,
};
