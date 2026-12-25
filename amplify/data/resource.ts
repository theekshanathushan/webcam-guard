import { type ClientSchema, a, defineData } from '@aws-amplify/backend';

const schema = a.schema({
  CameraEvent: a
    .model({ appName: a.string(), device: a.string(), usedAt: a.datetime(), action: a.string() })
    .authorization((allow) => [allow.owner()]),
  TrustedApp: a
    .model({ appName: a.string().required() })
    .authorization((allow) => [allow.owner()]),
  BlockedApp: a
    .model({ appName: a.string().required() })
    .authorization((allow) => [allow.owner()]),
});

export type Schema = ClientSchema<typeof schema>;
export const data = defineData({
  schema,
  authorizationModes: { defaultAuthorizationMode: 'userPool' },
});