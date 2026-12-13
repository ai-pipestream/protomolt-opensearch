package ai.pipestream.opensearch.acl;

import java.io.IOException;

import org.apache.lucene.index.LeafReaderContext;
import org.apache.lucene.index.Term;
import org.apache.lucene.search.CollectionStatistics;
import org.apache.lucene.search.IndexSearcher;
import org.apache.lucene.search.TermStatistics;

/**
 * A searcher over the same reader as another searcher that reports term and field statistics counted over the
 * documents open to everyone only.
 */
final class PublicStatisticsSearcher extends IndexSearcher {

    private final PublicDocuments documents;

    /**
     * Creates the searcher.
     *
     * @param searcher the searcher whose reader, similarity and query cache are used
     * @param documents the open documents
     */
    PublicStatisticsSearcher(IndexSearcher searcher, PublicDocuments documents) {
        super(searcher.getTopReaderContext());
        this.documents = documents;
        setSimilarity(searcher.getSimilarity());
        setQueryCache(searcher.getQueryCache());
        setQueryCachingPolicy(searcher.getQueryCachingPolicy());
    }

    /**
     * Counts the term over the open documents. A term that no open document contains counts as one document.
     */
    @Override
    public TermStatistics termStatistics(Term term, int docFreq, long totalTermFreq) throws IOException {
        long holders = 0;
        long occurrences = 0;
        for (LeafReaderContext leaf : getIndexReader().leaves()) {
            long[] counts = documents.term(leaf, term);
            holders += counts[0];
            occurrences += counts[1];
        }
        holders = Math.max(holders, 1);
        return new TermStatistics(term.bytes(), holders, Math.max(occurrences, holders));
    }

    /**
     * Counts the field over the open documents. A field that no open document holds counts as one document of
     * length one.
     */
    @Override
    public CollectionStatistics collectionStatistics(String field) throws IOException {
        if (super.collectionStatistics(field) == null) {
            return null;
        }
        long open = 0;
        long holders = 0;
        long length = 0;
        for (LeafReaderContext leaf : getIndexReader().leaves()) {
            PublicSegment segment = documents.segment(leaf);
            long[] counts = segment.field(leaf.reader(), field);
            open += segment.count();
            holders += counts[0];
            length += counts[1];
        }
        holders = Math.max(holders, 1);
        length = Math.max(length, holders);
        return new CollectionStatistics(field, Math.max(open, holders), holders, length, length);
    }
}
