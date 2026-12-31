/** Canonical grants proposed for passkey approval and verified WebAuthn answers. @module approvalDocument */
export { challenge, decode, decodeAnswer, decodeGrant, digest, encode, encodeAnswer, grantPayload,
  grantSigningInput, invocationDigest, verifyAnswer } from "./approval_document_codec.js";
export type { Answer, AnswerFacts, Cap, Challenge, Context, Credential, Document, ExpectedAnswer, GrantOperation, GrantTerms,
  PublicKey } from "./approval_document_codec.js";
