package ai.pipestream.opensearch.acl;

import java.io.IOException;
import java.util.concurrent.ConcurrentHashMap;

import org.apache.lucene.index.IndexReader;
import org.apache.lucene.index.LeafReaderContext;
import org.apache.lucene.index.Term;
import org.apache.lucene.search.Query;
import org.apache.lucene.util.BytesRef;
import org.opensearch.common.CheckedSupplier;
import org.opensearch.common.cache.Cache;
import org.opensearch.common.cache.CacheBuilder;

/**
 * Keeps, per node, the open documents of each segment and the term counts taken over them. A segment's entry is
 * dropped when the segment closes.
 */
final class PublicStatisticsCache {

    private final ConcurrentHashMap<IndexReader.CacheKey, Entry> segments = new ConcurrentHashMap<>();
    private final Cache<TermKey, long[]> terms;

    /**
     * Creates the cache.
     *
     * @param maxTerms how many term counts to keep; zero keeps none
     */
    PublicStatisticsCache(long maxTerms) {
        this.terms = maxTerms == 0
                ? null
                : CacheBuilder.<TermKey, long[]>builder().setMaximumWeight(maxTerms).build();
    }

    /**
     * Returns the open documents of a segment, loading them when the segment is new or the open query changed.
     *
     * @param leaf the segment
     * @param open the query matching the documents open to everyone
     * @param loader computes the open documents
     * @return the open documents of the segment
     * @throws IOException if the segment cannot be read
     */
    PublicSegment segment(LeafReaderContext leaf, Query open, CheckedSupplier<PublicSegment, IOException> loader)
            throws IOException {
        IndexReader.CacheHelper helper = leaf.reader().getCoreCacheHelper();
        if (helper == null) {
            return loader.get();
        }
        Entry entry = segments.get(helper.getKey());
        if (entry != null && entry.open().equals(open)) {
            return entry.segment();
        }
        PublicSegment loaded = loader.get();
        if (segments.put(helper.getKey(), new Entry(open, loaded)) == null) {
            helper.addClosedListener(segments::remove);
        }
        return loaded;
    }

    /**
     * Returns the count of a term over a segment's open documents.
     *
     * @param segment the open documents of the segment
     * @param term the term
     * @param loader counts the term
     * @return the document count and the occurrence count
     * @throws IOException if the segment cannot be read
     */
    long[] term(PublicSegment segment, Term term, CheckedSupplier<long[], IOException> loader) throws IOException {
        if (terms == null) {
            return loader.get();
        }
        TermKey key = new TermKey(segment.identity(), term.field(), BytesRef.deepCopyOf(term.bytes()));
        long[] known = terms.get(key);
        if (known == null) {
            known = loader.get();
            terms.put(key, known);
        }
        return known;
    }

    /**
     * Returns how many segments are held.
     *
     * @return the number of segments
     */
    int segments() {
        return segments.size();
    }

    private record Entry(Query open, PublicSegment segment) {
    }

    private record TermKey(Object segment, String field, BytesRef bytes) {
    }
}
