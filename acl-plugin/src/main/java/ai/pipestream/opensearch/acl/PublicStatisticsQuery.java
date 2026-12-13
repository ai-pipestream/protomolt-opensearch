package ai.pipestream.opensearch.acl;

import java.io.IOException;
import java.util.Objects;

import org.apache.lucene.search.BooleanClause;
import org.apache.lucene.search.IndexSearcher;
import org.apache.lucene.search.Query;
import org.apache.lucene.search.QueryVisitor;
import org.apache.lucene.search.ScoreMode;
import org.apache.lucene.search.Weight;

/**
 * Matches what the wrapped query matches and scores it with term and field statistics counted over the documents
 * open to everyone only.
 */
final class PublicStatisticsQuery extends Query {

    private final Query query;
    private final PublicDocuments documents;

    /**
     * Creates the query.
     *
     * @param query the query to score
     * @param documents the open documents
     */
    PublicStatisticsQuery(Query query, PublicDocuments documents) {
        this.query = query;
        this.documents = documents;
    }

    @Override
    public Query rewrite(IndexSearcher searcher) throws IOException {
        Query rewritten = query.rewrite(searcher);
        return rewritten == query ? this : new PublicStatisticsQuery(rewritten, documents);
    }

    @Override
    public Weight createWeight(IndexSearcher searcher, ScoreMode scoreMode, float boost) throws IOException {
        if (scoreMode.needsScores() == false) {
            return query.createWeight(searcher, scoreMode, boost);
        }
        return query.createWeight(new PublicStatisticsSearcher(searcher, documents), scoreMode, boost);
    }

    @Override
    public void visit(QueryVisitor visitor) {
        query.visit(visitor.getSubVisitor(BooleanClause.Occur.MUST, this));
    }

    @Override
    public String toString(String field) {
        return "PublicStatistics(" + query.toString(field) + ")";
    }

    @Override
    public boolean equals(Object other) {
        return sameClassAs(other)
                && query.equals(((PublicStatisticsQuery) other).query)
                && documents.equals(((PublicStatisticsQuery) other).documents);
    }

    @Override
    public int hashCode() {
        return Objects.hash(classHash(), query, documents);
    }
}
