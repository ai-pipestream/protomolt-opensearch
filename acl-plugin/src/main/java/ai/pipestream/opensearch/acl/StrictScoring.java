package ai.pipestream.opensearch.acl;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.apache.lucene.search.Query;
import org.apache.lucene.search.join.BitSetProducer;
import org.opensearch.common.lucene.search.Queries;
import org.opensearch.common.settings.Settings;
import org.opensearch.index.IndexSettings;
import org.opensearch.index.query.QueryShardContext;

/**
 * Applies strict scoring on the indices that ask for it: scores there use term and field statistics counted over
 * the documents open to everyone only.
 */
public final class StrictScoring {

    private final AclFields fields;
    private final PublicStatisticsCache cache;

    /**
     * Creates the strict scoring support of a node.
     *
     * @param settings node settings
     */
    public StrictScoring(Settings settings) {
        this.fields = AclSettings.fields(settings);
        this.cache = new PublicStatisticsCache(AclSettings.STRICT_SCORING_CACHE_MAX_TERMS.get(settings));
    }

    /**
     * Limits the statistics a query scores with when the shard's index has strict scoring on; otherwise returns
     * the query unchanged.
     *
     * @param query the query to score
     * @param context the shard context
     * @return the query to run
     * @throws IOException if the open documents query cannot be built
     */
    Query apply(Query query, QueryShardContext context) throws IOException {
        IndexSettings settings = context.getIndexSettings();
        if (settings.getValue(AclSettings.INDEX_ACL_ENABLED) == false
                || settings.getValue(AclSettings.INDEX_STRICT_SCORING) == false) {
            return query;
        }
        List<String> publicKeys = new ArrayList<>();
        for (String key : settings.getValue(AclSettings.INDEX_PUBLIC_KEYS)) {
            publicKeys.add(CallerPrincipalResolver.normalize(key));
        }
        Query open = AclQueries.openToAll(fields, publicKeys).toQuery(context);
        BitSetProducer roots = context.getMapperService().hasNested()
                ? context.bitsetFilter(Queries.newNonNestedFilter())
                : null;
        return new PublicStatisticsQuery(query, new PublicDocuments(open, roots, cache));
    }
}
