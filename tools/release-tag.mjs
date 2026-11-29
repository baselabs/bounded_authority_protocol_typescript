import semver from "semver";

const scopedTagPrefix = "baselabs_bounded_authority_protocol_verifier-v";

/** Both names are reserved for publication, regardless of which name is canonical. */
export function releaseTagCandidates(version) {
  return [`v${version}`, `${scopedTagPrefix}${version}`];
}

export function releaseTag(version) {
  const [bare, scoped] = releaseTagCandidates(version);
  return semver.lte(version, "2.1.0") ? bare : scoped;
}
