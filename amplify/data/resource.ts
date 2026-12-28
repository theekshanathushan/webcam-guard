import { type ClientSchema, a, defineData } from '@aws-amplify/backend';

// Optional app identity fields, filled in by the Windows agent (see identity.py).
// A rule's kind comes from the first identity field that is set:
//   packageFamily -> Store app, signer (+ appName) -> signed app, sha256 -> unsigned app.
// A rule with none of them is an old name-only rule.
const identity = {
  packageFamily: a.string(), // Store/MSIX package family name
  signer: a.string(), // full subject of a valid signing certificate
  publisher: a.string(), // signer's display name (for showing only, never matched)
  sha256: a.string(), // file hash
  path: a.string(), // full exe path (for showing only, never matched)
};

const schema = a.schema({
  CameraEvent: a
    .model({
      appName: a.string(),
      device: a.string(),
      usedAt: a.datetime(),
      action: a.string(),
      ...identity,
      verification: a.string(), // signature status, e.g. Valid, NotSigned, HashMismatch
    })
    .authorization((allow) => [allow.owner()]),
  TrustedApp: a
    .model({ appName: a.string().required(), ...identity })
    .authorization((allow) => [allow.owner()]),
  BlockedApp: a
    .model({ appName: a.string().required(), ...identity })
    .authorization((allow) => [allow.owner()]),
  SecurityReport: a
    .model({
      device: a.string().required(),
      scanType: a.string(), // 'fast' | 'defender'
      status: a.string(), // 'requested' | 'scanning' | 'complete' | 'failed'
      riskLevel: a.string(), // 'safe' | 'warn' | 'high'
      summary: a.string(),
      adBlockActive: a.boolean(),
      defenderActive: a.boolean(),
      firewallActive: a.boolean(),
      findingsJson: a.string(),
      scannedAt: a.datetime(),
    })
    .authorization((allow) => [allow.owner()]),
});

export type Schema = ClientSchema<typeof schema>;
export const data = defineData({
  schema,
  authorizationModes: { defaultAuthorizationMode: 'userPool' },
});
