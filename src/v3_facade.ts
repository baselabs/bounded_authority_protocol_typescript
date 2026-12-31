// Explicit public major-3 surface. Profile implementation helpers stay internal.
export {
  ARCHIVE_PREFIX, MAXIMA, MAXIMUM_BOUNDS, REQUEST_PREFIX, ROW_PREFIX, acceptablePublicKey, assembleCompact,
  base64urlDecode, base64urlEncode, boundaryAnchorSigningInput, boundsMaximum, boundsNew, canonicalSignature,
  checkChain, checkEnvelope, checkRequest, classifyRequest, decodeGrant, decodeProof, derToRaw,
  encodeAnchoredExport, encodeConsumptionEntry, grantSigningInput, jwkDecodePublic, jwkEncodePublic,
  jwkFromPublicKey, keyTransitionSigningInput, matchAll, normalizeLowS, parseSelector, proofSigningInput,
  publicKeyThumbprintRaw, requestDigest, selectorMatches, sha256, thumbprint, thumbprintPreimage, thumbprintRaw,
  typedProject, untrustedKeyLocator, uriNormalize, verifyAnchoredExport, verifyGrant, verifyHistoricalAnchor,
  verifyHolder, verifyKeyTransition,
} from "./v3.js";
export type {
  AnchorFacts, AnchoredExportFacts, AnchoredExportInput, ArchivedObject, BoundaryAnchorProducer, Bounds,
  ChainFacts, ChainInput, ConsumptionEntry, EcPublic, EncodedAnchoredExport, EncodedConsumptionEntry,
  ExpectedAnchor, ExpectedAnchoredExport, ExpectedChain, ExpectedExport, ExpectedGrant, ExpectedKeyTransition,
  ExpectedRequest, GrantProducer, HistoricalKeyChain, HistoricalPublicKey, KeyTransitionFacts,
  KeyTransitionProducer, MaximaKey, OperationInput, ProofProducer, Selector, SelectorInput, SigningInput,
  TrustedIssuer,
} from "./v3.js";
