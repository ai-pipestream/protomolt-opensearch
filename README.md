# protomolt-opensearch

OpenSearch plugins for protomolt.

## acl-plugin

`protomolt-acl` limits search results on ACL protected indices to the documents the caller may read. It runs next
to the built-in OpenSearch Security plugin: Security authenticates the caller (internal users, or OpenID Connect from Keycloak
or Entra), and this plugin reads the caller's user name and backend roles from
the request and adds an access filter to the query.

Built for OpenSearch 3.10.0 only. A plugin zip installs on exactly the OpenSearch version it was built against.

### Index setup

An index is protected when it is created with `index.protomolt.acl.enabled: true`. The setting cannot be changed
afterwards. Documents carry:

| Field | Type | Meaning |
|---|---|---|
| `acl_allow` | keyword | Principal keys that grant read access. One match is enough. |
| `acl_deny` | keyword | Principal keys that are refused. Any match hides the document. |
| `acl_gates` | nested, with keyword `allow` | Each gate must hold at least one of the caller's principal keys. |
| `acl_complete` | boolean | Must be `true`. A document whose ACL could not be read completely is never returned. |

Field names can be changed with the node settings `protomolt.acl.allow_field`, `protomolt.acl.deny_field`, `protomolt.acl.gates_field`,
`protomolt.acl.gate_allow_field` and `protomolt.acl.complete_field`.

The caller's principal keys are the user name and each backend role the Security plugin reports, plus the keys stored
for that user name in the plugin's principal store. All keys are lower-cased before matching, so index the ACL values
lower-cased. A caller with no authenticated user matches nothing.

### Principal store

Keys a caller holds beyond its login (expanded groups, linked accounts, access classes) are kept in the system index
`.protomolt-acl-principals`, one document per Security plugin user name. Only the plugin reads it; callers cannot.
Replace a user's keys with:

```
PUT /_plugins/protomolt_acl/principals/{user}
{"keys": ["atlassian-account:...", "atlassian-group:...", "public:public"]}
```

This needs the cluster permission `cluster:admin/protomolt/acl/principals/put`.

Each node caches a caller's stored keys after reading them:

| Setting | Default | Meaning |
| --- | --- | --- |
| `protomolt.acl.principals.cache_ttl` | `30s` | How long a node keeps a caller's keys. `0` reads the store on every protected request. |
| `protomolt.acl.principals.cache_max_entries` | `100000` | How many callers a node keeps. |

A put clears the caller from the cache of the node that handled it, so that node applies new keys at once. Other
nodes apply them when their entry expires, so a removed key can still grant reads on another node for up to
`cache_ttl`.

A caller's login and stored keys together must not exceed the protected index's `index.max_terms_count` (65536 by
default); a search by a caller over that limit fails with 400 and returns nothing.

### Searches

- `_search`, `_count` and `_msearch` on a protected index get the access filter. Unprotected indices in the same
  request are not filtered.
- When the plugin cannot tell which indices a search reaches (for example cross-cluster searches), every index in it
  is filtered.
- These are rejected on protected indices, wherever they sit in the search body (query, `post_filter`, rescore,
  aggregations, a `wrapper` query), because each shows statistics or terms of documents the caller may not read:
  - `suggest`, `global` aggregations and `significant_text` aggregations;
  - `explain: true`, also inside `top_hits` and `inner_hits`;
  - `profile: true`, which prints the terms a prefix, wildcard or fuzzy query expands to;
  - `more_like_this`, which picks its terms by how many documents hold them (its `min_doc_freq` and
    `max_doc_freq` turn a search into an exact count);
  - score scripts that call `totalTermFreq` or `sumTotalTermFreq`, inline or stored;
  - a search pipeline written into the request body (`search_pipeline` as an object). It runs after the plugin's
    check and its script processor can switch `explain` on. Pipelines stored by an administrator and named in the
    request are kept; do not let one of them turn on `explain` or `profile` for protected indices.
- `significant_terms` aggregations get the access filter added to their background filter, so background counts only
  cover documents the caller can read.
- get, mget and term vectors return a document the caller may not read as not found. The ACL fields are read with an
  internal realtime multi get, so source filtering on the request does not skip the check.
- The explain API, term statistics, field statistics (term vectors need `"field_statistics": false`), artificial
  documents and multi term vectors are rejected on protected indices.

### Strict scoring

Lucene keeps term statistics per shard, for every document in it. The access filter decides which documents match,
not which documents are counted. So by default, as in stock OpenSearch and with built-in document-level security,
keyword (BM25) scores are computed from all documents of the shard, hidden ones included. For a term in a
document the caller can read, the score shows roughly how many hidden documents also contain it, and hidden
documents can reorder the results. In `StrictScoringIT`, with 60 hidden documents holding `budget` the score of
the same readable page drops from 0.439 to 0.045, and `holiday plan` ranks the pages in a different order.

Strict scoring closes this. It is a per-index option, off by default:

| Index setting | Default | Meaning |
| --- | --- | --- |
| `index.protomolt.acl.strict_scoring.enabled` | `false` | Count term statistics over the documents open to everyone only. |
| `index.protomolt.acl.strict_scoring.public_keys` | `["public:public"]` | Principal keys that every caller of the index holds. |

Both can be set when the index is created and changed later with the index settings API; a change applies to the
next search. With strict scoring on:

- A document counts for statistics when it is open to everyone: `acl_complete` is true, `acl_allow` holds one of
  the public keys, `acl_deny` is empty and every gate holds a public key. Its nested documents count with it.
- Document frequencies, document counts and average field lengths of the caller's query and of `rescore`
  queries come from those documents alone. Hidden and restricted documents never change a score, so ranking by
  rarity stays but says nothing about them. Scores of open documents equal the scores in an index that holds
  the open documents and nothing else.
- Field lengths are read from the stored length norms, which keep lengths up to 39 terms exactly and round longer
  ones down by up to 6%. For longer fields the average length, and so the scores, can differ slightly from such
  an index.
- Which documents match does not change. Vector scores do not use these statistics and are untouched.
- A term that no open document contains counts as contained in one document, so a restricted page the caller can
  read still scores for it.
- Statistics are counted per shard. `dfs_query_then_fetch` runs but does not combine them across shards.
- `cross_fields` and fuzzy matching weigh each term by its own count instead of blending counts across fields or
  spellings.
- `inner_hits` of nested queries, `include_named_queries_score` and rescorers other than `query` are rejected,
  because their scores are computed outside the wrapped query. `inner_hits` of `collapse` are kept.
- In a search over several indices each index follows its own setting; the rejections above apply when any of
  them is strict.

Ranking is only as good as the open documents are representative: in an index with few or no open documents every
term weighs about the same. List in `public_keys` only keys that every caller holds, for example the key of all
licensed users of the source system. A key that some callers lack would let documents they cannot read into the
statistics.

The count costs a pass over the postings of each query term the first time a segment sees it. Each node keeps the
open documents of every segment and up to `protomolt.acl.strict_scoring.cache_max_terms` term counts (node
setting, default `100000`; `0` keeps none). On 20,000 generated documents the median search took 4 ms by default,
9 ms on the first strict run and 5 ms repeated.

### What statistics still show

- Without strict scoring, scores carry the shard-wide statistics described above.
- A term that occurs in no readable document adds nothing to any score, with or without strict scoring.
- Built-in document-level security also shows hidden documents in `significant_terms` and `significant_text`
  background counts (`bg_count` 51 for 1 readable document in `ScoreStatisticsIT`). The plugin does not.
- The term dictionary is shared. A prefix, wildcard or fuzzy query expands over terms of hidden documents too, up
  to its expansion limit; the expanded terms are never returned.
- Scripts are checked for the two Painless score functions only. A script engine added by another plugin could
  read statistics its own way, and pipelines stored by an administrator are not inspected.

### Build and test

```
./gradlew build
```

Builds the plugin zip into `acl-plugin/build/distributions/`, runs the unit tests and the container tests:

- `AclFilterPluginIT` installs the zip into an `opensearchproject/opensearch:3.10.0` container with the Security
  plugin on and reads as several internal users.
- `KeycloakLoginIT` adds an OpenID Connect auth domain backed by a Keycloak container
  (`quay.io/keycloak/keycloak:26.8.2`), logs users in through Keycloak and checks that the user name and `groups`
  claim from the access token drive the filter, and that stored keys add groups the token does not carry.
- `RealConfluenceAclIT` and `RealSharePointAclIT` index protomolt's document security for real Confluence pages and
  SharePoint drives, lists and items (fixtures in `src/integrationTest/resources/fixtures/`) and check that the plugin's search and get, and the Security
  plugin's document-level security, give exactly protomolt's own read decision for every caller and item.
- `RealExhaustiveAclIT` runs protomolt's exhaustive fixture the same way: 64 callers (every subset of six identities)
  against documents with deny rules, a gate, write-only rules and no rules.
- `GeneratedAclScaleIT` indexes 20,000 generated documents with random allow, deny and gate keys and checks that
  callers with 5, 500, 5,000 and 65,535 keys get exactly the documents the ACL rule allows by search and get, and that
  a caller over `index.max_terms_count` is refused. It writes median timings to
  `acl-plugin/build/reports/acl-scale/timings.txt`.
- `ScoreStatisticsIT` checks the statistics rules above and records the numbers to
  `acl-plugin/build/reports/acl-scale/score-statistics.txt`.
- `StrictScoringIT` checks strict scoring: 17 query shapes (match, phrase, multi field, nested, function and script
  score, rescore, fuzzy and others) score the same with 3 and with 60 hidden documents, open documents score as in
  an index of the open documents alone (also on 20,000 generated documents), the setting can be switched on an
  existing index, and every request listed under Searches is refused. It records the numbers to
  `acl-plugin/build/reports/acl-scale/strict-scoring.txt`.
- `DlsComparisonIT` runs the same documents through the plugin and through built-in document-level security (a terms
  lookup into a principals index) and records where they differ. Docker is required. Any compiler, javadoc or Gradle deprecation
warning fails the build.

Install on a node:

```
bin/opensearch-plugin install file:///path/to/protomolt-acl-<version>-os3.10.0.zip
```
