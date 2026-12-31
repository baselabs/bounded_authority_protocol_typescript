/**
 * Verifies a major-2 grant and holder proof for independently hashed artifact bytes.
 * @module detachedArtifact
 */
export { assembleCompact, checkEnvelope, checkRequest, classifyRequest, decodeProof, proofSigningInput, verifyHolder } from "./detached_artifact_proof.js";
export type { ArtifactFacts, ArtifactRequestClassification, DecodedProof, ExpectedArtifact, ExpectedArtifactHolder,
  OutsideFacts, Proof } from "./detached_artifact_proof.js";
export { artifactDigest, artifactDigestFinal, artifactDigestInit, artifactDigestUpdate } from "./detached_artifact_digest.js";
export type { ArtifactDigestState } from "./detached_artifact_digest.js";
export { ingestionReferenceDigest, recoveryFingerprint, recoveryFingerprintForFacts } from "./detached_artifact_records.js";
export type { IngestionRecord, RecoveryContext, RecoveryMembers, Retention } from "./detached_artifact_records.js";

/** Signed records matched against an independent consumption journal. */
export * as consumptionRecord from "./consumption_record.js";
