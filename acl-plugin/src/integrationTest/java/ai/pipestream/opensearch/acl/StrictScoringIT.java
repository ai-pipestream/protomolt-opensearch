package ai.pipestream.opensearch.acl;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Checks strict scoring on a real node: with {@code index.protomolt.acl.strict_scoring.enabled} on, scores are the
 * same whatever the hidden documents hold and equal those of an index of the open documents alone, and the requests
 * that show statistics or terms of hidden documents are refused. Records the observed numbers to
 * {@code build/reports/acl-scale/strict-scoring.txt}.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class StrictScoringIT {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String PASSWORD = "Us3r-Strict-Test!pw";
    private static final String MAPPING = """
            {
              "settings": {
                "index.protomolt.acl.enabled": %s,
                "index.protomolt.acl.strict_scoring.enabled": %s,
                "number_of_shards": %d,
                "number_of_replicas": 0
              },
              "mappings": { "properties": {
                "doc_id": { "type": "keyword" },
                "title": { "type": "text" },
                "body": { "type": "text" },
                "tag": { "type": "keyword" },
                "sections": { "type": "nested", "properties": { "text": { "type": "text" } } },
                "acl_allow": { "type": "keyword", "normalizer": "lowercase" },
                "acl_deny": { "type": "keyword", "normalizer": "lowercase" },
                "acl_complete": { "type": "boolean" },
                "acl_gates": { "type": "nested", "properties": { "allow": { "type": "keyword", "normalizer": "lowercase" } } }
              } }
            }
            """;

    /** Search bodies whose scores must not depend on hidden documents. */
    private static final Map<String, String> QUERIES = queries();

    /** Queries that blend term counts across fields or spellings; strict scoring counts each term on its own. */
    private static final List<String> BLENDED = List.of("cross_fields", "fuzzy");

    private static final int SCALE_DOCUMENTS = 20_000;
    private static final int SCALE_WORDS = 3_000;
    private static final int SCALE_QUERIES = 100;

    private record Doc(String id, String title, String body, String tag, List<String> sections, List<String> allow,
            List<String> deny, List<List<String>> gates) {

        Map<String, Object> source() {
            Map<String, Object> source = new LinkedHashMap<>();
            source.put("doc_id", id);
            source.put("title", title);
            source.put("body", body);
            source.put("tag", tag);
            source.put("sections", sections.stream().map(text -> Map.of("text", text)).toList());
            source.put("acl_allow", allow);
            source.put("acl_deny", deny);
            source.put("acl_gates", gates.stream().map(keys -> Map.of("allow", keys)).toList());
            source.put("acl_complete", true);
            return source;
        }
    }

    private static final List<String> PUBLIC = List.of("public:public");

    private static final List<Doc> OPEN = List.of(
            open("open-1", "budget review", "budget plan for the whole team", "finance", "budget table", "plan"),
            open("open-2", "holiday cover", "holiday cover", "people"),
            open("open-3", "season review", "budget budget review of the summer season", "finance", "budget"),
            open("open-4", "team lunch", "lunch plan", "people", "menu for the team"),
            open("open-5", "draft budget", "plan the next budget draft with finance", "finance"),
            open("open-6", "roadmap", "plan review plan", "product", "roadmap plan", "budget of the roadmap"),
            new Doc("open-gated", "gated budget", "budget notes behind an open gate", "finance", List.of("budget"),
                    PUBLIC, List.of(), List.of(List.of("public:public", "grp:legal"))));

    private static final List<Doc> RESTRICTED = List.of(
            new Doc("denied-other", "budget review", "budget review that one group may not read", "finance",
                    List.of("budget"), PUBLIC, List.of("grp:other"), List.of()),
            new Doc("gated-viewer", "merger budget", "budget for the merger behind a gate", "finance",
                    List.of("merger budget"), PUBLIC, List.of(), List.of(List.of("grp:viewer"))),
            new Doc("team-1", "merger notes", "budget merger notes", "finance", List.of("merger timeline"),
                    List.of("grp:viewer"), List.of(), List.of()),
            new Doc("team-2", "merger holiday", "merger timeline and holiday cover", "people", List.of(),
                    List.of("grp:viewer"), List.of(), List.of()));

    private final List<String> report = new ArrayList<>();
    private OpenSearchNode node;

    private static Doc open(String id, String title, String body, String tag, String... sections) {
        return new Doc(id, title, body, tag, List.of(sections), PUBLIC, List.of(), List.of());
    }

    private static List<Doc> hidden(String prefix, int count, String body) {
        List<Doc> docs = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            docs.add(new Doc(prefix + i, "merger budget review", body, "finance", List.of("budget merger", "plan"),
                    List.of("grp:board"), List.of(), List.of()));
        }
        return docs;
    }

    private static Map<String, String> queries() {
        Map<String, String> queries = new LinkedHashMap<>();
        queries.put("match", "\"query\":{\"match\":{\"body\":\"budget\"}}");
        queries.put("match several terms", "\"query\":{\"match\":{\"body\":\"budget plan merger holiday\"}}");
        queries.put("phrase", "\"query\":{\"match_phrase\":{\"body\":\"budget plan\"}}");
        queries.put("best_fields", "\"query\":{\"multi_match\":{\"query\":\"budget review\","
                + "\"fields\":[\"title^2\",\"body\"]}}");
        queries.put("bool", "\"query\":{\"bool\":{\"must\":[{\"match\":{\"body\":\"merger\"}}],"
                + "\"should\":[{\"match\":{\"title\":\"notes\"}},{\"term\":{\"tag\":\"finance\"}}]}}");
        queries.put("query_string", "\"query\":{\"query_string\":{"
                + "\"query\":\"body:(budget OR merger) AND NOT title:draft\"}}");
        queries.put("keyword term", "\"query\":{\"term\":{\"tag\":\"finance\"}}");
        queries.put("dis_max", "\"query\":{\"dis_max\":{\"tie_breaker\":0.3,\"queries\":["
                + "{\"match\":{\"title\":\"budget\"}},{\"match\":{\"body\":\"budget\"}}]}}");
        queries.put("nested", "\"query\":{\"nested\":{\"path\":\"sections\",\"score_mode\":\"avg\","
                + "\"query\":{\"match\":{\"sections.text\":\"budget plan\"}}}}");
        queries.put("function_score", "\"query\":{\"function_score\":{\"query\":{\"match\":{\"body\":\"budget\"}},"
                + "\"functions\":[{\"filter\":{\"term\":{\"tag\":\"finance\"}},\"weight\":3}],"
                + "\"boost_mode\":\"multiply\"}}");
        queries.put("script_score", "\"query\":{\"script_score\":{\"query\":{\"match\":{\"body\":\"merger budget\"}},"
                + "\"script\":{\"source\":\"_score * 2 + 1\"}}}");
        queries.put("scoring prefix", "\"query\":{\"prefix\":{\"body\":{\"value\":\"bud\","
                + "\"rewrite\":\"scoring_boolean\"}}}");
        queries.put("constant_score", "\"query\":{\"constant_score\":{\"filter\":{\"match\":{\"body\":\"budget\"}},"
                + "\"boost\":2}}");
        queries.put("wrapper", "\"query\":{\"wrapper\":{\"query\":\"" + Base64.getEncoder().encodeToString(
                "{\"match\":{\"body\":\"budget review\"}}".getBytes(StandardCharsets.UTF_8)) + "\"}}");
        queries.put("rescore", "\"query\":{\"match\":{\"body\":\"plan\"}},\"rescore\":{\"window_size\":20,"
                + "\"query\":{\"rescore_query\":{\"match\":{\"body\":\"budget\"}},"
                + "\"query_weight\":0.5,\"rescore_query_weight\":2}}");
        queries.put("cross_fields", "\"query\":{\"multi_match\":{\"query\":\"budget review\","
                + "\"fields\":[\"title\",\"body\"],\"type\":\"cross_fields\"}}");
        queries.put("fuzzy", "\"query\":{\"match\":{\"body\":{\"query\":\"budgat mergr\",\"fuzziness\":\"AUTO\"}}}");
        return queries;
    }

    @BeforeAll
    void startNode() throws Exception {
        node = OpenSearchNode.start();
        List<Doc> visible = new ArrayList<>(OPEN);
        visible.addAll(RESTRICTED);
        List<Doc> few = hidden("hidden-few-", 3, "quarterly figures");
        List<Doc> many = hidden("hidden-many-", 60, "budget budgets secret merger holiday review");
        create("strict-a", true, true, 2, visible, few);
        create("strict-b", true, true, 2, visible, many);
        create("plain-a", true, false, 2, visible, few);
        create("plain-b", true, false, 2, visible, many);
        create("toggle", true, false, 2, visible, many);
        create("strict-one", true, true, 1, visible, many);
        create("plain-one", true, false, 1, visible, many);
        create("public-only", false, false, 1, OPEN, List.of());

        node.admin("PUT", "/_plugins/_security/api/roles/strict_reader", """
                {"cluster_permissions":["cluster_composite_ops_ro"],
                 "index_permissions":[{"index_patterns":["strict-*","plain-*","toggle","public-only","scale-*"],
                   "allowed_actions":["read"]}]}
                """);
        node.admin("PUT", "/_plugins/_security/api/internalusers/viewer",
                "{\"password\":\"" + PASSWORD + "\",\"backend_roles\":[\"grp:viewer\",\"public:public\"]}");
        node.admin("PUT", "/_plugins/_security/api/internalusers/outsider",
                "{\"password\":\"" + PASSWORD + "\",\"backend_roles\":[\"public:public\"]}");
        node.admin("PUT", "/_plugins/_security/api/rolesmapping/strict_reader",
                "{\"users\":[\"viewer\",\"outsider\"]}");
        node.admin("PUT", "/_scripts/term-count",
                "{\"script\":{\"lang\":\"painless\",\"source\":\"totalTermFreq(params.field, params.term)\"}}");
    }

    @AfterAll
    void stopNode() throws IOException {
        if (node != null) {
            node.close();
        }
        Path file = Path.of("build", "reports", "acl-scale", "strict-scoring.txt");
        Files.createDirectories(file.getParent());
        Files.write(file, report, StandardCharsets.UTF_8);
    }

    private void create(String index, boolean protect, boolean strict, int shards, List<Doc> first, List<Doc> second)
            throws IOException, InterruptedException {
        node.admin("PUT", "/" + index, MAPPING.formatted(protect, strict, shards));
        for (List<Doc> docs : List.of(first, second)) {
            if (docs.isEmpty() == false) {
                bulk(index, docs);
            }
        }
    }

    private void bulk(String index, List<Doc> docs) throws IOException, InterruptedException {
        StringBuilder bulk = new StringBuilder();
        for (Doc doc : docs) {
            bulk.append(JSON.writeValueAsString(Map.of("index", Map.of("_index", index, "_id", doc.id()))))
                    .append('\n').append(JSON.writeValueAsString(doc.source())).append('\n');
        }
        JsonNode response = node.admin("POST", "/_bulk?refresh=true", bulk.toString());
        assertThat(response.path("errors").asBoolean()).as(response.toString()).isFalse();
    }

    private OpenSearchNode.Response search(String user, String index, String body, String parameters)
            throws IOException, InterruptedException {
        return node.request(user, PASSWORD, "POST", "/" + index + "/_search" + parameters,
                "{\"size\":100,\"_source\":false," + body + "}");
    }

    /** Returns the score of every hit by document id. */
    private Map<String, String> scores(String user, String index, String body, String parameters)
            throws IOException, InterruptedException {
        OpenSearchNode.Response response = search(user, index, body, parameters);
        assertThat(response.status()).as(index + " " + body + ": " + response.body()).isEqualTo(200);
        Map<String, String> scores = new TreeMap<>();
        for (JsonNode hit : response.body().path("hits").path("hits")) {
            scores.put(hit.path("_id").asText(), hit.path("_score").asText());
        }
        return scores;
    }

    private Map<String, String> scores(String user, String index, String body)
            throws IOException, InterruptedException {
        return scores(user, index, body, "");
    }

    private void assertRefused(String index, String body, String parameters, String reason)
            throws IOException, InterruptedException {
        OpenSearchNode.Response response = search("viewer", index, body, parameters);
        assertThat(response.status()).as(body + ": " + response.body()).isEqualTo(400);
        assertThat(response.body().path("error").path("reason").asText()).isEqualTo(reason);
        assertThat(response.body().toString()).doesNotContain("secret", "hidden-");
    }

    @Test
    void hiddenDocumentsDoNotChangeAnyScore() throws Exception {
        for (Map.Entry<String, String> query : QUERIES.entrySet()) {
            for (String parameters : List.of("", "?search_type=dfs_query_then_fetch")) {
                Map<String, String> withFew = scores("viewer", "strict-a", query.getValue(), parameters);
                Map<String, String> withMany = scores("viewer", "strict-b", query.getValue(), parameters);

                assertThat(withFew).as(query.getKey()).isNotEmpty();
                assertThat(withMany).as(query.getKey() + parameters).isEqualTo(withFew);
            }
        }
        report.add("strict: " + QUERIES.size() + " query shapes score the same with 3 and with 60 hidden documents,"
                + " also with dfs_query_then_fetch");
    }

    @Test
    void withoutStrictScoringHiddenDocumentsShiftScoresAndRanking() throws Exception {
        String body = QUERIES.get("match");
        Map<String, String> withFew = scores("viewer", "plain-a", body);
        Map<String, String> withMany = scores("viewer", "plain-b", body);
        report.add("default 'budget' scores, 3 hidden documents: " + withFew);
        report.add("default 'budget' scores, 60 hidden documents: " + withMany);
        report.add("strict  'budget' scores, either way: " + scores("viewer", "strict-b", body));
        assertThat(withMany.keySet()).isEqualTo(withFew.keySet());
        assertThat(withMany).isNotEqualTo(withFew);

        String rarity = "\"query\":{\"match\":{\"body\":\"holiday plan\"}}";
        List<String> openOrder = order("public-only", rarity);
        List<String> plainOrder = order("plain-one", rarity);
        List<String> strictOrder = order("strict-one", rarity);
        report.add("'holiday plan' ranking: open documents alone " + openOrder + ", default " + plainOrder
                + ", strict " + strictOrder);
        assertThat(openOrder.indexOf("open-2")).as("'holiday' is rarer than 'plan' in the open documents")
                .isLessThan(openOrder.indexOf("open-4"));
        assertThat(plainOrder.indexOf("open-2")).as("60 hidden documents make 'holiday' look common")
                .isGreaterThan(plainOrder.indexOf("open-4"));
        assertThat(strictOrder.indexOf("open-2")).isLessThan(strictOrder.indexOf("open-4"));
    }

    private List<String> order(String index, String body) throws IOException, InterruptedException {
        OpenSearchNode.Response response = search("viewer", index, body, "");
        assertThat(response.status()).as(response.body().toString()).isEqualTo(200);
        List<String> ids = new ArrayList<>();
        for (JsonNode hit : response.body().path("hits").path("hits")) {
            ids.add(hit.path("_id").asText());
        }
        return ids;
    }

    @Test
    void openDocumentsScoreAsInAnIndexOfOpenDocumentsOnly() throws Exception {
        String openIds = JSON.writeValueAsString(OPEN.stream().map(Doc::id).toList());
        int compared = 0;
        for (Map.Entry<String, String> query : QUERIES.entrySet()) {
            if (BLENDED.contains(query.getKey())) {
                continue;
            }
            String body = query.getValue().replaceFirst("\"query\":",
                    "\"post_filter\":{\"ids\":{\"values\":" + openIds + "}},\"query\":");
            Map<String, String> expected = scores("viewer", "public-only", body);

            assertThat(scores("viewer", "strict-one", body)).as(query.getKey()).isEqualTo(expected);
            assertThat(scores("outsider", "strict-one", body)).as(query.getKey()).isEqualTo(expected);
            compared += expected.size();
        }
        report.add("strict: " + compared + " scores of open documents equal those of an index holding the open"
                + " documents only");
    }

    @Test
    void rarityStillRanksUnderStrictScoring() throws Exception {
        Map<String, String> scores =
                scores("viewer", "strict-one", "\"query\":{\"match\":{\"body\":\"plan holiday\"}}");

        assertThat(Double.parseDouble(scores.get("open-2")))
                .as("'holiday' is in one open document, 'plan' in four")
                .isGreaterThan(Double.parseDouble(scores.get("open-4")));
    }

    @Test
    void termsOutsideOpenDocumentsStillScore() throws Exception {
        Map<String, String> scores = scores("viewer", "strict-b", "\"query\":{\"match\":{\"body\":\"merger\"}}");

        assertThat(scores.keySet()).containsExactly("gated-viewer", "team-1", "team-2");
        assertThat(scores.values()).allSatisfy(score -> assertThat(Double.parseDouble(score)).isGreaterThan(0));
    }

    @Test
    void theSettingCanBeChangedOnAnExistingIndex() throws Exception {
        String body = QUERIES.get("match several terms");
        assertThat(scores("viewer", "toggle", body)).isEqualTo(scores("viewer", "plain-b", body));

        node.admin("PUT", "/toggle/_settings", "{\"index.protomolt.acl.strict_scoring.enabled\":true}");
        Map<String, String> strict = scores("viewer", "strict-b", body);
        assertThat(scores("viewer", "toggle", body)).isEqualTo(strict);

        node.admin("PUT", "/toggle/_settings",
                "{\"index.protomolt.acl.strict_scoring.public_keys\":[\"Public:Public\",\"GRP:Viewer\"]}");
        assertThat(scores("viewer", "toggle", body)).as("team documents now count as open").isNotEqualTo(strict);

        node.admin("PUT", "/toggle/_settings", "{\"index.protomolt.acl.strict_scoring.public_keys\":null}");
        assertThat(scores("viewer", "toggle", body)).isEqualTo(strict);

        node.admin("PUT", "/toggle/_settings", "{\"index.protomolt.acl.strict_scoring.enabled\":false}");
        assertThat(scores("viewer", "toggle", body)).isEqualTo(scores("viewer", "plain-b", body));
    }

    @Test
    void searchAcrossStrictAndDefaultIndicesScoresEachByItsOwnSetting() throws Exception {
        OpenSearchNode.Response response = search("viewer", "strict-b,plain-b", QUERIES.get("match"), "");
        assertThat(response.status()).as(response.body().toString()).isEqualTo(200);
        Map<String, String> strict = new TreeMap<>();
        Map<String, String> plain = new TreeMap<>();
        for (JsonNode hit : response.body().path("hits").path("hits")) {
            (hit.path("_index").asText().equals("strict-b") ? strict : plain)
                    .put(hit.path("_id").asText(), hit.path("_score").asText());
        }

        assertThat(strict).isEqualTo(scores("viewer", "strict-b", QUERIES.get("match")));
        assertThat(plain).isEqualTo(scores("viewer", "plain-b", QUERIES.get("match")));
    }

    @Test
    void requestsThatShowHiddenStatisticsAreRefusedOnEveryProtectedIndex() throws Exception {
        String moreLikeThis = "{\"more_like_this\":{\"fields\":[\"body\"],\"like\":\"secret secret budget\","
                + "\"min_term_freq\":1,\"min_doc_freq\":60,\"max_query_terms\":1}}";
        String likeRefused = "more_like_this is not supported on ACL protected indices";
        String scriptRefused = "scripts that read term statistics are not supported on ACL protected indices";
        String explainRefused = "explain is not supported on ACL protected indices";
        for (String index : List.of("plain-b", "strict-b")) {
            assertRefused(index, "\"query\":" + moreLikeThis, "", likeRefused);
            assertRefused(index, "\"post_filter\":" + moreLikeThis, "", likeRefused);
            assertRefused(index, "\"aggs\":{\"like\":{\"filter\":" + moreLikeThis + "}}", "", likeRefused);
            assertRefused(index, "\"query\":{\"bool\":{\"must\":[{\"wrapper\":{\"query\":\""
                    + Base64.getEncoder().encodeToString(moreLikeThis.getBytes(StandardCharsets.UTF_8))
                    + "\"}}]}}", "", likeRefused);
            assertRefused(index, "\"query\":{\"script_score\":{\"query\":{\"match_all\":{}},"
                    + "\"script\":{\"source\":\"totalTermFreq('body', 'secret')\"}}}", "", scriptRefused);
            assertRefused(index, "\"query\":{\"function_score\":{\"query\":{\"match_all\":{}},"
                    + "\"script_score\":{\"script\":{\"source\":\"sumTotalTermFreq('body')\"}}}}", "", scriptRefused);
            assertRefused(index, "\"query\":{\"script_score\":{\"query\":{\"match_all\":{}},\"script\":{"
                    + "\"id\":\"term-count\",\"params\":{\"field\":\"body\",\"term\":\"secret\"}}}}", "",
                    scriptRefused);
            assertRefused(index, "\"profile\":true,\"query\":{\"prefix\":{\"body\":\"sec\"}}", "",
                    "profile is not supported on ACL protected indices");
            assertRefused(index, "\"query\":{\"match\":{\"body\":\"budget\"}},\"search_pipeline\":{"
                    + "\"request_processors\":[{\"script\":{\"source\":\"ctx._source['explain'] = true\"}}]}", "",
                    "search pipelines defined in the request are not supported on ACL protected indices");
            assertRefused(index, "\"query\":{\"match\":{\"body\":\"budget\"}},"
                    + "\"aggs\":{\"top\":{\"top_hits\":{\"explain\":true}}}", "", explainRefused);
        }
        assertRefused("plain-b", "\"query\":{\"nested\":{\"path\":\"sections\",\"query\":{\"match\":{"
                + "\"sections.text\":\"budget\"}},\"inner_hits\":{\"explain\":true}}}", "", explainRefused);
    }

    @Test
    void strictScoringRefusesScoresItCannotLimit() throws Exception {
        String innerHits = "\"query\":{\"nested\":{\"path\":\"sections\",\"query\":{\"match\":{"
                + "\"sections.text\":\"budget\"}},\"inner_hits\":{}}}";
        String named = "\"query\":{\"match\":{\"body\":{\"query\":\"budget\",\"_name\":\"budget\"}}}";
        String rescore = "\"query\":{\"match\":{\"body\":\"budget\"}},\"rescore\":{\"window_size\":10,"
                + "\"query\":{\"rescore_query\":{\"match\":{\"body\":\"plan\"}}}}";

        assertRefused("strict-b", innerHits, "", "inner_hits are not supported with strict scoring");
        assertRefused("strict-b", named, "?include_named_queries_score=true",
                "named query scores are not supported with strict scoring");
        assertRefused("strict-b,plain-b", innerHits, "", "inner_hits are not supported with strict scoring");

        assertThat(search("viewer", "plain-b", innerHits, "").status()).isEqualTo(200);
        assertThat(search("viewer", "plain-b", named, "?include_named_queries_score=true").status()).isEqualTo(200);
        assertThat(search("viewer", "strict-b", named, "").status()).isEqualTo(200);
        assertThat(search("viewer", "strict-b", rescore, "").status()).isEqualTo(200);
    }

    @Test
    void strictScoringKeepsCollapseCountAndMultiSearch() throws Exception {
        OpenSearchNode.Response collapsed = search("viewer", "strict-b", "\"query\":{\"match\":{\"body\":\"budget\"}},"
                + "\"collapse\":{\"field\":\"tag\",\"inner_hits\":{\"name\":\"by_tag\",\"size\":5}}", "");
        assertThat(collapsed.status()).as(collapsed.body().toString()).isEqualTo(200);
        assertThat(collapsed.body().toString()).contains("by_tag").doesNotContain("hidden-");

        OpenSearchNode.Response count = node.request("viewer", PASSWORD, "POST", "/strict-b/_count",
                "{\"query\":{\"match\":{\"body\":\"budget\"}}}");
        assertThat(count.status()).isEqualTo(200);
        assertThat(count.body().path("count").asInt())
                .isEqualTo(scores("viewer", "strict-b", QUERIES.get("match")).size());

        OpenSearchNode.Response multi = node.request("viewer", PASSWORD, "POST", "/_msearch",
                "{\"index\":\"strict-b\"}\n{\"_source\":false,\"size\":100," + QUERIES.get("match") + "}\n"
                        + "{\"index\":\"strict-a\"}\n{\"_source\":false,\"size\":100," + QUERIES.get("match") + "}\n");
        assertThat(multi.status()).as(multi.body().toString()).isEqualTo(200);
        assertThat(topHits(multi.body().path("responses").path(0).path("hits"))).isNotEmpty()
                .isEqualTo(topHits(multi.body().path("responses").path(1).path("hits")));
    }

    @Test
    void unprotectedIndicesKeepEveryRequest() throws Exception {
        for (String body : List.of(
                "\"explain\":true,\"profile\":true,\"query\":{\"match\":{\"body\":\"budget\"}}",
                "\"query\":{\"more_like_this\":{\"fields\":[\"body\"],\"like\":\"budget plan\","
                        + "\"min_term_freq\":1,\"min_doc_freq\":1}}",
                "\"query\":{\"script_score\":{\"query\":{\"match_all\":{}},"
                        + "\"script\":{\"source\":\"totalTermFreq('body', 'budget')\"}}}")) {
            OpenSearchNode.Response response = search("viewer", "public-only", body, "");
            assertThat(response.status()).as(body + ": " + response.body()).isEqualTo(200);
            assertThat(response.body().path("hits").path("hits")).isNotEmpty();
        }
    }

    @Test
    void generatedDocumentsScoreLikeTheirOpenSubset() throws Exception {
        Random random = new Random(20261201L);
        node.admin("PUT", "/scale-strict", MAPPING.formatted(true, true, 1));
        node.admin("PUT", "/scale-plain", MAPPING.formatted(true, false, 1));
        node.admin("PUT", "/scale-open", MAPPING.formatted(false, false, 1));
        int open = 0;
        for (int from = 0; from < SCALE_DOCUMENTS; from += 2_000) {
            List<Doc> all = new ArrayList<>();
            List<Doc> openOnly = new ArrayList<>();
            for (int i = from; i < from + 2_000; i++) {
                int audience = random.nextInt(10);
                List<String> allow = audience < 4 ? PUBLIC : List.of(audience < 7 ? "grp:viewer" : "grp:board");
                Doc doc = new Doc("doc-" + i, words(random, 3), words(random, 8 + random.nextInt(13)),
                        "tag-" + random.nextInt(20), List.of(), allow, List.of(), List.of());
                all.add(doc);
                if (audience < 4) {
                    openOnly.add(doc);
                }
            }
            bulk("scale-strict", all);
            bulk("scale-plain", all);
            bulk("scale-open", openOnly);
            open += openOnly.size();
        }
        List<String> queries = new ArrayList<>();
        for (int i = 0; i < SCALE_QUERIES; i++) {
            queries.add("\"track_scores\":true,\"track_total_hits\":true,"
                    + "\"sort\":[\"_score\",{\"doc_id\":\"asc\"}],"
                    + "\"query\":{\"match\":{\"body\":\"" + words(random, 2) + "\"}}");
        }

        long strictFirst = took("scale-strict", queries);
        long strictAgain = took("scale-strict", queries);
        took("scale-plain", queries);
        long plain = took("scale-plain", queries);
        int compared = 0;
        for (String query : queries) {
            JsonNode expected = hits("viewer", "scale-open", query);
            JsonNode actual = hits("outsider", "scale-strict", query);
            assertThat(actual.path("total")).as(query).isEqualTo(expected.path("total"));
            assertThat(topHits(actual)).as(query).isEqualTo(topHits(expected));
            assertThat(hits("viewer", "scale-strict", query).path("total"))
                    .isEqualTo(hits("viewer", "scale-plain", query).path("total"));
            compared += topHits(expected).size();
        }
        assertThat(compared).isGreaterThan(SCALE_QUERIES * 50);
        report.add("scale: " + SCALE_DOCUMENTS + " documents, " + open + " open; " + compared + " top scores over "
                + SCALE_QUERIES + " two-word searches equal those of an index holding the open documents only");
        report.add("scale: median took per search, default " + plain + " ms, strict first run " + strictFirst
                + " ms, strict repeated " + strictAgain + " ms");
    }

    private static String words(Random random, int count) {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < count; i++) {
            double skew = random.nextDouble();
            text.append(i == 0 ? "" : " ").append('w').append((int) (SCALE_WORDS * skew * skew * skew));
        }
        return text.toString();
    }

    private JsonNode hits(String user, String index, String body) throws IOException, InterruptedException {
        OpenSearchNode.Response response = search(user, index, body, "");
        assertThat(response.status()).as(index + " " + body + ": " + response.body()).isEqualTo(200);
        return response.body().path("hits");
    }

    private static List<String> topHits(JsonNode hits) {
        List<String> top = new ArrayList<>();
        for (JsonNode hit : hits.path("hits")) {
            top.add(hit.path("_id").asText() + "=" + hit.path("_score").asText());
        }
        return top;
    }

    private long took(String index, List<String> queries) throws IOException, InterruptedException {
        long[] took = new long[queries.size()];
        for (int i = 0; i < took.length; i++) {
            OpenSearchNode.Response response = search("viewer", index, queries.get(i), "");
            assertThat(response.status()).as(response.body().toString()).isEqualTo(200);
            took[i] = response.body().path("took").asLong();
        }
        Arrays.sort(took);
        return took[took.length / 2];
    }
}
