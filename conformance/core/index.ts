// Every runtime-neutral conformance core, in a stable order. Each lane runs all of them.
import type { Core } from "./types.js";
import { core as v1 } from "./v1.js";
import { core as v2 } from "./v2.js";
import { core as v3 } from "./v3.js";
import { core as localLoopbackHttp } from "./local_loopback_http.js";
import { core as roleAttestation } from "./role_attestation.js";
import { core as roleAttestationEs256 } from "./role_attestation_es256.js";
import { core as contentAssertion } from "./content_assertion.js";
import { core as strictEd25519, stringOrUri } from "./strict_ed25519.js";
import { core as producerCanonicality } from "./producer_canonicality.js";
import { core as selectorFloatZero } from "./selector_float_zero.js";
import { core as selectorNesting } from "./selector_nesting.js";

import { core as contentAssertionEs256 } from "./content_assertion_es256.js";
import { core as actionApproval } from "./action_approval.js";
import { core as holderCustodyAttestation } from "./holder_custody_attestation.js";

import { core as authenticatedOperations } from "./authenticated_operations.js";

import { core as hostProjection } from "./host_projection.js";

import { core as signedResponse } from "./signed_response.js";

import { core as detachedArtifact } from "./detached_artifact.js";

import { core as toolCallArtifact } from "./tool_call_artifact.js";

import { core as holderAdmission } from "./holder_admission.js";

import { core as detachedArtifactDigests } from "./detached_artifact_digests.js";

import { core as offlineGrant } from "./offline_grant.js";

import { core as consumptionRecord } from "./consumption_record.js";

import { core as queryProjection } from "./query_projection.js";

import { core as permissionAnswer } from "./permission_answer.js";

import { core as offlineChain } from "./offline_chain.js";

import { core as delegatedGrant } from "./delegated_grant.js";
import { core as budgetAssertion } from "./budget_assertion.js";

import { core as budgetWindow } from "./budget_window.js";

import { core as sessionBounds } from "./session_bounds.js";

import { core as approvalDocument } from "./approval_document.js";
import { core as approvalDocumentV2 } from "./approval_document_v2.js";
import { core as effectStatement } from "./effect_statement.js";

import { core as evidenceArchive } from "./evidence_archive.js";

import { core as crossSurface } from "./cross_surface.js";

export const CORES: readonly Core[] = [v1, v2, v3, localLoopbackHttp, roleAttestation, roleAttestationEs256, contentAssertion, strictEd25519, stringOrUri, producerCanonicality, selectorFloatZero, selectorNesting, contentAssertionEs256, actionApproval, holderCustodyAttestation, authenticatedOperations, hostProjection, signedResponse, detachedArtifact, toolCallArtifact, holderAdmission, detachedArtifactDigests, offlineGrant, consumptionRecord, queryProjection, permissionAnswer, offlineChain, delegatedGrant, budgetAssertion, budgetWindow, sessionBounds, approvalDocument, approvalDocumentV2, effectStatement, evidenceArchive, crossSurface];
