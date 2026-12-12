"""prismpath.exports.gemara_policy_terms: the signed terms of a release that the Gemara Policy carries beyond its rules.

A release signs more than its rules image. It names the information points the rules are built with, the git remotes
a call may reach, the process limit, the Context Cloud requirements, and whether it widens the policy it replaces.
The Gemara Policy schema has no field for most of these, so each goes where the schema has the nearest honest place.
A thing the release names goes in `scope.in.technologies`, as the egress hosts already do. The policy a release
replaces goes in the metadata's mapping references, which already name the manifest. A number, a threshold or a yes
has no typed field anywhere in a Policy, so it is one sentence of the description, in the manifest's own key names.
A term the manifest does not state is not written, and a release with none of these terms exports as it did before.
The Policy carries what the manifest signs and nothing it infers."""
from dataclasses import dataclass
from typing import Any, List, Mapping

# The manifest keys whose value is a list of words the release names. Each word becomes one technology.
_NAMED_THINGS = (
    ("points", "information point"),
    ("allowed_remotes", "allowed git remote"),
)

# The manifest keys with a number or a word as the value, in the order the description states them. `cc_protected` is
# not here, since the Policy already writes it as sensitivity entries, and `cc_index` is a file the release names by
# hash, which becomes a technology.
_STATED_VALUES = (
    "max_processes",
    "timeout_s",
    "shell_many",
    "local_model",
    "cc_freshness_s",
    "cc_required_certainty",
    "cc_engine_agreement",
)
_STATED_LISTS = ("grant_classes", "toolchain_dirs", "ro_mounts")

REPLACED_POLICY_REFERENCE_ID = "prismpath-replaced-policy"


@dataclass(frozen=True)
class PolicyTerms:
    """What the signed terms add to a Policy, each part already in the shape of the Policy's own field."""
    technologies: List[str]
    mapping_references: List[Mapping[str, str]]
    description_sentence: str


def policy_terms(manifest: Any) -> PolicyTerms:
    """The extra terms of `manifest`, which is a `policy_manifest.Manifest`."""
    technologies: List[str] = []
    for key, label in _NAMED_THINGS:
        names = manifest.get(key)
        if isinstance(names, (list, tuple)):
            technologies += [f"{label} {name}" for name in names]
    index = manifest.files.get("cc_index")
    if index is not None:
        technologies.append(f"Context Cloud index {index.path} with SHA-256 {index.sha256}")
    references: List[Mapping[str, str]] = []
    if manifest.replaces:
        references.append({
            "id": REPLACED_POLICY_REFERENCE_ID,
            "title": "The policy image this release replaces",
            "version": manifest.replaces,
            "description": f"The release follows the policy with image hash {manifest.replaces} in stream "
                           f"{manifest.stream}.",
        })
    return PolicyTerms(technologies, references, _sentence(manifest))


def _sentence(manifest: Any) -> str:
    """One sentence stating the terms that have no field in a Policy, or an empty string when there are none."""
    stated: List[str] = []
    if manifest.replaces:
        # A first release has nothing to widen, and the manifest requires `replaces` whenever `widens` is no, so the
        # widening term is a statement only about a policy that was replaced.
        stated.append(f"widens {'yes' if manifest.widens else 'no'}, the signer's statement of whether the release "
                      "allows more than the policy it replaces")
    for key in _STATED_VALUES:
        value = manifest.get(key)
        if value is not None:
            stated.append(f"{key} {value}")
    for key in _STATED_LISTS:
        value = manifest.get(key)
        if isinstance(value, (list, tuple)) and value:
            stated.append(f"{key} {' and '.join(str(item) for item in value)}")
    if not stated:
        return ""
    return (" Signed terms with no field in a Policy are " + ", ".join(stated) + ". The manifest states them, and the "
            "sealing tool refuses a term that no enforcement point holds.")
