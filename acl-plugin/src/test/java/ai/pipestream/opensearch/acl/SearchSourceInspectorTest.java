package ai.pipestream.opensearch.acl;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.apache.lucene.search.join.ScoreMode;
import org.junit.jupiter.api.Test;
import org.opensearch.index.query.InnerHitBuilder;
import org.opensearch.index.query.MoreLikeThisQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.query.functionscore.ScoreFunctionBuilders;
import org.opensearch.script.Script;
import org.opensearch.script.ScriptType;
import org.opensearch.search.aggregations.AggregationBuilders;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.collapse.CollapseBuilder;

class SearchSourceInspectorTest {

    private static final Map<String, String> STORED = Map.of(
            "term-count", "totalTermFreq(params.field, params.term)",
            "doubled", "_score * 2");

    private static final String MORE_LIKE_THIS = "more_like_this is not supported on ACL protected indices";
    private static final String STATISTICS_SCRIPT =
            "scripts that read term statistics are not supported on ACL protected indices";

    private static String rejection(SearchSourceBuilder source, boolean strict) throws IOException {
        return SearchSourceInspector.rejection(source, strict, STORED::get);
    }

    private static MoreLikeThisQueryBuilder moreLikeThis() {
        return QueryBuilders.moreLikeThisQuery(new String[] {"body"}, new String[] {"merger budget"}, null);
    }

    private static QueryBuilder wrapper(String json) {
        return QueryBuilders.wrapperQuery(json.getBytes(StandardCharsets.UTF_8));
    }

    private static Script inline(String source) {
        return new Script(ScriptType.INLINE, "painless", source, Map.of());
    }

    @Test
    void ordinarySearchesPass() throws IOException {
        SearchSourceBuilder source = new SearchSourceBuilder()
                .query(QueryBuilders.boolQuery()
                        .must(QueryBuilders.matchQuery("body", "budget plan"))
                        .must(QueryBuilders.matchQuery("more_like_this_notes", "totalTermFreq explain"))
                        .must(wrapper("{\"match\":{\"body\":\"budget\"}}"))
                        .should(QueryBuilders.scriptScoreQuery(QueryBuilders.matchAllQuery(), inline("_score * 2")))
                        .filter(QueryBuilders.termQuery("explain", false)))
                .postFilter(QueryBuilders.termQuery("tag", "plan"))
                .aggregation(AggregationBuilders.terms("tags").field("tag")
                        .subAggregation(AggregationBuilders.topHits("top").size(1)))
                .explain(false);

        assertThat(rejection(source, false)).isNull();
        assertThat(rejection(source, true)).isNull();
    }

    @Test
    void moreLikeThisIsRefusedWhereverItSits() throws IOException {
        List<SearchSourceBuilder> sources = List.of(
                new SearchSourceBuilder().query(moreLikeThis()),
                new SearchSourceBuilder().query(QueryBuilders.boolQuery().should(
                        QueryBuilders.constantScoreQuery(QueryBuilders.boolQuery().filter(moreLikeThis())))),
                new SearchSourceBuilder().postFilter(moreLikeThis()),
                new SearchSourceBuilder().aggregation(AggregationBuilders.filter("like", moreLikeThis())),
                new SearchSourceBuilder().query(wrapper(
                        "{\"more_like_this\":{\"fields\":[\"body\"],\"like\":\"merger\"}}")),
                new SearchSourceBuilder().query(QueryBuilders.nestedQuery(
                        "sections", wrapper(" {\"bool\":{\"must\":[" + moreLikeThis() + "]}}"), ScoreMode.Avg)));

        for (SearchSourceBuilder source : sources) {
            assertThat(rejection(source, false)).as(source.toString()).isEqualTo(MORE_LIKE_THIS);
        }
    }

    @Test
    void wrapperInsideWrapperIsRead() throws IOException {
        String inner = java.util.Base64.getEncoder().encodeToString(
                "{\"more_like_this\":{\"fields\":[\"body\"],\"like\":\"merger\"}}".getBytes(StandardCharsets.UTF_8));
        SearchSourceBuilder source = new SearchSourceBuilder()
                .query(wrapper("{\"wrapper\":{\"query\":\"" + inner + "\"}}"));

        assertThat(rejection(source, false)).isEqualTo(MORE_LIKE_THIS);
    }

    @Test
    void scriptsReadingTermStatisticsAreRefused() throws IOException {
        List<SearchSourceBuilder> sources = List.of(
                new SearchSourceBuilder().query(QueryBuilders.scriptScoreQuery(
                        QueryBuilders.matchAllQuery(), inline("totalTermFreq('body', 'merger')"))),
                new SearchSourceBuilder().query(QueryBuilders.functionScoreQuery(
                        QueryBuilders.matchAllQuery(),
                        ScoreFunctionBuilders.scriptFunction(inline("1 + sumTotalTermFreq ('body')")))),
                new SearchSourceBuilder().query(QueryBuilders.scriptScoreQuery(
                        QueryBuilders.matchAllQuery(),
                        new Script(ScriptType.STORED, null, "term-count", Map.of("field", "body")))),
                new SearchSourceBuilder().query(wrapper("{\"script_score\":{\"query\":{\"match_all\":{}},"
                        + "\"script\":\"totalTermFreq('body','merger')\"}}")));

        for (SearchSourceBuilder source : sources) {
            assertThat(rejection(source, false)).as(source.toString()).isEqualTo(STATISTICS_SCRIPT);
        }
    }

    @Test
    void otherStoredScriptsPass() throws IOException {
        SearchSourceBuilder source = new SearchSourceBuilder().query(QueryBuilders.scriptScoreQuery(
                QueryBuilders.matchAllQuery(), new Script(ScriptType.STORED, null, "doubled", Map.of())));
        SearchSourceBuilder unknown = new SearchSourceBuilder().query(QueryBuilders.scriptScoreQuery(
                QueryBuilders.matchAllQuery(), new Script(ScriptType.STORED, null, "missing", Map.of())));

        assertThat(rejection(source, false)).isNull();
        assertThat(rejection(unknown, false)).isNull();
    }

    @Test
    void explainProfileAndRequestPipelinesAreRefused() throws IOException {
        assertThat(rejection(new SearchSourceBuilder().explain(true), false))
                .isEqualTo("explain is not supported on ACL protected indices");
        assertThat(rejection(new SearchSourceBuilder().aggregation(
                AggregationBuilders.topHits("top").explain(true)), false))
                .isEqualTo("explain is not supported on ACL protected indices");
        assertThat(rejection(new SearchSourceBuilder().query(QueryBuilders.nestedQuery(
                "sections", QueryBuilders.matchAllQuery(), ScoreMode.Avg)
                .innerHit(new InnerHitBuilder().setExplain(true))), false))
                .isEqualTo("explain is not supported on ACL protected indices");
        assertThat(rejection(new SearchSourceBuilder().profile(true), false))
                .isEqualTo("profile is not supported on ACL protected indices");
        assertThat(rejection(new SearchSourceBuilder().searchPipelineSource(
                Map.of("request_processors", List.of())), false))
                .isEqualTo("search pipelines defined in the request are not supported on ACL protected indices");
    }

    @Test
    void strictScoringRefusesInnerHitsAndNamedQueryScores() throws IOException {
        SearchSourceBuilder innerHits = new SearchSourceBuilder().query(QueryBuilders.nestedQuery(
                "sections", QueryBuilders.matchQuery("sections.text", "budget"), ScoreMode.Avg)
                .innerHit(new InnerHitBuilder()));
        SearchSourceBuilder namedScores = new SearchSourceBuilder()
                .query(QueryBuilders.matchQuery("body", "budget").queryName("budget"))
                .includeNamedQueriesScores(true);

        assertThat(rejection(innerHits, false)).isNull();
        assertThat(rejection(innerHits, true)).isEqualTo("inner_hits are not supported with strict scoring");
        assertThat(rejection(namedScores, false)).isNull();
        assertThat(rejection(namedScores, true)).isEqualTo("named query scores are not supported with strict scoring");
    }

    @Test
    void strictScoringKeepsCollapseInnerHits() throws IOException {
        SearchSourceBuilder source = new SearchSourceBuilder()
                .query(QueryBuilders.matchQuery("body", "budget"))
                .collapse(new CollapseBuilder("tag").setInnerHits(new InnerHitBuilder("by-tag")));

        assertThat(rejection(source, true)).isNull();
    }
}
