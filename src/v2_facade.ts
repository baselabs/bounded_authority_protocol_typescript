// Public major-2 exports. Sibling profiles use the verifier's shared internal grant stages.
export {
  ARCHIVE_PREFIX, MAXIMA, MAXIMUM_BOUNDS, REQUEST_PREFIX, ROW_PREFIX, assembleCompact, base64urlDecode,
  base64urlEncode, boundaryAnchorSigningInput, boundsMaximum, boundsNew, checkChain, checkEnvelope,
  checkRequest, classifyRequest, decodeGrant, decodeProof, encodeAnchoredExport, encodeConsumptionEntry,
  grantSigningInput, jwkDecodePublic, jwkEncodePublic, keyTransitionSigningInput, matchAll, parseSelector,
  proofSigningInput, requestDigest, selectorMatches, sha256, thumbprint, typedProject, untrustedKeyLocator,
  uriNormalize, verifyAnchoredExport, verifyGrant, verifyHistoricalAnchor, verifyHolder, verifyKeyTransition,
} from "./v2.js";
export type {
  AnchorFacts, AnchoredExportFacts, AnchoredExportInput, ArchivedObject, BoundaryAnchorProducer, Bounds,
  ChainFacts, ChainInput, ConsumptionEntry, EncodedAnchoredExport, EncodedConsumptionEntry, ExpectedAnchor,
  ExpectedAnchoredExport, ExpectedChain, ExpectedExport, ExpectedGrant, ExpectedKeyTransition, ExpectedRequest,
  GrantProducer, HistoricalKeyChain, HistoricalPublicKey, KeyTransitionFacts, KeyTransitionProducer,
  MaximaKey, OperationInput, ProofProducer, Selector, SelectorInput, SigningInput, TrustedIssuer,
} from "./v2.js";
