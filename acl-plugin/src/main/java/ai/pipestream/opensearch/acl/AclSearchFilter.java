package ai.pipestream.opensearch.acl;

import java.util.ArrayList;
import java.io.IOException;
import java.util.Collection;
import java.util.List;
import java.util.function.Function;
import java.util.function.Supplier;

import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.search.SearchAction;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.ActionFilter;
import org.opensearch.action.support.ActionFilterChain;
import org.opensearch.action.support.ActionRequestMetadata;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.OptionallyResolvedIndices;
import org.opensearch.cluster.metadata.ResolvedIndices;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.search.aggregations.AggregationBuilder;
import org.opensearch.search.aggregations.bucket.global.GlobalAggregationBuilder;
import org.opensearch.search.aggregations.bucket.terms.SignificantTermsAggregationBuilder;
import org.opensearch.search.aggregations.bucket.terms.SignificantTextAggregationBuilder;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.rescore.QueryRescorerBuilder;
import org.opensearch.search.rescore.RescorerBuilder;
import org.opensearch.tasks.Task;

/**
 * Adds the ACL access query to every search that reaches an ACL protected index, and to the background filter of
 * significant terms aggregations. Requests that show statistics or terms of documents the caller may not read are
 * refused. When an index of the search has strict scoring on, the caller's query and rescore queries are wrapped so
 * that they score with statistics of the documents open to everyone.
 */
public final class AclSearchFilter implements ActionFilter {

    /** Runs after the Security plugin's filter, which uses {@link Integer#MIN_VALUE}. */
    public static final int ORDER = 1000;

    private final Supplier<ClusterState> clusterState;
    private final CallerPrincipalResolver principals;
    private final AclFields fields;
    private final StrictScoring scoring;
    private final Function<String, String> storedScripts;

    /**
     * Creates the filter.
     *
     * @param clusterState supplies the current cluster state
     * @param principals resolves the caller's principal keys
     * @param fields the ACL field names
     * @param scoring the node's strict scoring support
     * @param storedScripts returns the source of a stored script by id, or null when there is none
     */
    public AclSearchFilter(
            Supplier<ClusterState> clusterState,
            CallerPrincipalResolver principals,
            AclFields fields,
            StrictScoring scoring,
            Function<String, String> storedScripts) {
        this.clusterState = clusterState;
        this.principals = principals;
        this.fields = fields;
        this.scoring = scoring;
        this.storedScripts = storedScripts;
    }

    @Override
    public int order() {
        return ORDER;
    }

    @Override
    public <Request extends ActionRequest, Response extends ActionResponse> void apply(
            Task task,
            String action,
            Request request,
            ActionRequestMetadata<Request, Response> actionRequestMetadata,
            ActionListener<Response> listener,
            ActionFilterChain<Request, Response> chain) {
        if (!SearchAction.NAME.equals(action) || !(request instanceof SearchRequest searchRequest)) {
            chain.proceed(task, action, request, listener);
            return;
        }
        Scope scope = scope(actionRequestMetadata.resolvedIndices());
        if (scope.unprotected()) {
            chain.proceed(task, action, request, listener);
            return;
        }
        if (scope.mappingRejection() != null) {
            listener.onFailure(new OpenSearchStatusException(scope.mappingRejection(), RestStatus.BAD_REQUEST));
            return;
        }
        SearchSourceBuilder source = searchRequest.source() == null ? new SearchSourceBuilder() : searchRequest.source();
        String rejection;
        try {
            rejection = unsupported(source, scope.strict());
        } catch (IOException e) {
            listener.onFailure(e);
            return;
        }
        if (rejection != null) {
            listener.onFailure(new OpenSearchStatusException(rejection, RestStatus.BAD_REQUEST));
            return;
        }
        principals.resolve(ActionListener.wrap(keys -> {
            QueryBuilder access = scope.protectedIndices() == null
                    ? AclQueries.access(fields, keys)
                    : AclQueries.accessForIndices(fields, keys, scope.protectedIndices());
            QueryBuilder scored = source.query();
            if (scope.strict()) {
                scored = scored == null ? null : new PublicStatisticsQueryBuilder(scored, scoring);
                limitRescorers(source);
            }
            source.query(AclQueries.restrict(scored, access));
            if (source.aggregations() != null) {
                limitBackgrounds(source.aggregations().getAggregatorFactories(), access);
            }
            searchRequest.source(source);
            chain.proceed(task, action, request, listener);
        }, listener::onFailure));
    }

    private Scope scope(OptionallyResolvedIndices resolved) {
        if (!(resolved instanceof ResolvedIndices known) || !known.remote().asRawExpressions().isEmpty()) {
            return Scope.ALL;
        }
        ClusterState state = clusterState.get();
        List<String> protectedIndices = new ArrayList<>();
        boolean strict = false;
        for (String name : known.local().namesOfIndices(state)) {
            IndexMetadata index = state.metadata().index(name);
            if (index != null && AclSettings.INDEX_ACL_ENABLED.get(index.getSettings())) {
                String mappingRejection = AclMappings.rejection(index, fields);
                if (mappingRejection != null) {
                    return new Scope(null, false, mappingRejection);
                }
                protectedIndices.add(name);
                strict = strict || AclSettings.INDEX_STRICT_SCORING.get(index.getSettings());
            }
        }
        return protectedIndices.isEmpty() ? Scope.NONE : new Scope(protectedIndices, strict, null);
    }

    private void limitRescorers(SearchSourceBuilder source) {
        if (source.rescores() == null) {
            return;
        }
        List<RescorerBuilder<?>> rescorers = new ArrayList<>();
        for (RescorerBuilder<?> rescorer : source.rescores()) {
            QueryRescorerBuilder query = (QueryRescorerBuilder) rescorer;
            QueryRescorerBuilder limited = new QueryRescorerBuilder(
                    new PublicStatisticsQueryBuilder(query.getRescoreQuery(), scoring))
                    .setQueryWeight(query.getQueryWeight())
                    .setRescoreQueryWeight(query.getRescoreQueryWeight())
                    .setScoreMode(query.getScoreMode());
            if (query.windowSize() != null) {
                limited.windowSize(query.windowSize());
            }
            rescorers.add(limited);
        }
        source.clearRescorers();
        rescorers.forEach(source::addRescorer);
    }

    private static void limitBackgrounds(Collection<AggregationBuilder> aggregations, QueryBuilder access) {
        for (AggregationBuilder aggregation : aggregations) {
            if (aggregation instanceof SignificantTermsAggregationBuilder terms) {
                terms.backgroundFilter(AclQueries.restrict(terms.backgroundFilter(), access));
            }
            limitBackgrounds(aggregation.getSubAggregations(), access);
        }
    }

    private String unsupported(SearchSourceBuilder source, boolean strict) throws IOException {
        if (source.suggest() != null) {
            return "suggest is not supported on ACL protected indices";
        }
        if (source.aggregations() != null) {
            for (AggregationBuilder aggregation : source.aggregations().getAggregatorFactories()) {
                if (aggregation instanceof GlobalAggregationBuilder) {
                    return "global aggregations are not supported on ACL protected indices";
                }
            }
            if (containsSignificantText(source.aggregations().getAggregatorFactories())) {
                return "significant text aggregations are not supported on ACL protected indices";
            }
        }
        if (strict && source.rescores() != null) {
            for (RescorerBuilder<?> rescorer : source.rescores()) {
                if (rescorer instanceof QueryRescorerBuilder == false) {
                    return "only query rescorers are supported with strict scoring";
                }
            }
        }
        return SearchSourceInspector.rejection(source, strict, storedScripts);
    }

    private static boolean containsSignificantText(Collection<AggregationBuilder> aggregations) {
        for (AggregationBuilder aggregation : aggregations) {
            if (aggregation instanceof SignificantTextAggregationBuilder
                    || containsSignificantText(aggregation.getSubAggregations())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Which indices of a search are protected.
     *
     * @param protectedIndices concrete protected index names, or null when every index is treated as protected
     * @param strict whether a protected index of the search has, or may have, strict scoring on
     */
    private record Scope(List<String> protectedIndices, boolean strict, String mappingRejection) {

        static final Scope ALL = new Scope(null, true, null);
        static final Scope NONE = new Scope(List.of(), false, null);

        boolean unprotected() {
            return protectedIndices != null && protectedIndices.isEmpty();
        }
    }
}
