package ai.pipestream.opensearch.acl;

import java.io.IOException;
import java.util.Map;
import java.util.Objects;

import org.apache.lucene.search.BooleanClause;
import org.apache.lucene.search.Query;
import org.opensearch.core.ParseField;
import org.opensearch.core.common.ParsingException;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.index.query.AbstractQueryBuilder;
import org.opensearch.index.query.InnerHitContextBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilderVisitor;
import org.opensearch.index.query.QueryRewriteContext;
import org.opensearch.index.query.QueryShardContext;

/**
 * Wraps a query so that, on indices with strict scoring on, it is scored with statistics counted over the documents
 * open to everyone only. On other indices the wrapped query runs unchanged.
 */
public final class PublicStatisticsQueryBuilder extends AbstractQueryBuilder<PublicStatisticsQueryBuilder> {

    /** Name of the query in requests and on the wire. */
    public static final String NAME = "protomolt_acl_public_statistics";

    private static final ParseField QUERY_FIELD = new ParseField("query");

    private final QueryBuilder query;
    private final StrictScoring scoring;

    /**
     * Creates the builder.
     *
     * @param query the query to score
     * @param scoring the node's strict scoring support
     */
    public PublicStatisticsQueryBuilder(QueryBuilder query, StrictScoring scoring) {
        this.query = Objects.requireNonNull(query, "query");
        this.scoring = scoring;
    }

    /**
     * Reads the builder from a stream.
     *
     * @param in the stream
     * @param scoring the node's strict scoring support
     * @throws IOException if the stream cannot be read
     */
    public PublicStatisticsQueryBuilder(StreamInput in, StrictScoring scoring) throws IOException {
        super(in);
        this.query = in.readNamedWriteable(QueryBuilder.class);
        this.scoring = scoring;
    }

    /**
     * Parses the builder from a request body.
     *
     * @param parser the parser, positioned inside the query object
     * @param scoring the node's strict scoring support
     * @return the builder
     * @throws IOException if the body cannot be read
     */
    public static PublicStatisticsQueryBuilder fromXContent(XContentParser parser, StrictScoring scoring)
            throws IOException {
        QueryBuilder query = null;
        float boost = DEFAULT_BOOST;
        String queryName = null;
        String field = null;
        for (XContentParser.Token token = parser.nextToken();
                token != XContentParser.Token.END_OBJECT;
                token = parser.nextToken()) {
            if (token == XContentParser.Token.FIELD_NAME) {
                field = parser.currentName();
            } else if (token == XContentParser.Token.START_OBJECT
                    && QUERY_FIELD.match(field, parser.getDeprecationHandler())) {
                query = parseInnerQueryBuilder(parser);
            } else if (token.isValue() && BOOST_FIELD.match(field, parser.getDeprecationHandler())) {
                boost = parser.floatValue();
            } else if (token.isValue() && NAME_FIELD.match(field, parser.getDeprecationHandler())) {
                queryName = parser.text();
            } else {
                throw new ParsingException(
                        parser.getTokenLocation(), "[" + NAME + "] query does not support [" + field + "]");
            }
        }
        if (query == null) {
            throw new ParsingException(parser.getTokenLocation(), "[" + NAME + "] requires a [query]");
        }
        return new PublicStatisticsQueryBuilder(query, scoring).boost(boost).queryName(queryName);
    }

    /**
     * Returns the wrapped query.
     *
     * @return the query to score
     */
    public QueryBuilder query() {
        return query;
    }

    @Override
    protected void doWriteTo(StreamOutput out) throws IOException {
        out.writeNamedWriteable(query);
    }

    @Override
    protected void doXContent(XContentBuilder builder, Params params) throws IOException {
        builder.startObject(NAME);
        builder.field(QUERY_FIELD.getPreferredName());
        query.toXContent(builder, params);
        printBoostAndQueryName(builder);
        builder.endObject();
    }

    @Override
    protected Query doToQuery(QueryShardContext context) throws IOException {
        return scoring.apply(query.toQuery(context), context);
    }

    @Override
    protected QueryBuilder doRewrite(QueryRewriteContext context) throws IOException {
        QueryBuilder rewritten = query.rewrite(context);
        return rewritten == query ? this : new PublicStatisticsQueryBuilder(rewritten, scoring);
    }

    @Override
    protected void extractInnerHitBuilders(Map<String, InnerHitContextBuilder> innerHits) {
        InnerHitContextBuilder.extractInnerHits(query, innerHits);
    }

    @Override
    public void visit(QueryBuilderVisitor visitor) {
        visitor.accept(this);
        query.visit(visitor.getChildVisitor(BooleanClause.Occur.MUST));
    }

    @Override
    protected boolean doEquals(PublicStatisticsQueryBuilder other) {
        return query.equals(other.query);
    }

    @Override
    protected int doHashCode() {
        return query.hashCode();
    }

    @Override
    public String getWriteableName() {
        return NAME;
    }
}
