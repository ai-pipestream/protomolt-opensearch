package ai.pipestream.opensearch.acl;

import java.io.IOException;
import java.util.Objects;

import org.apache.lucene.index.LeafReaderContext;
import org.apache.lucene.index.ReaderUtil;
import org.apache.lucene.index.Term;
import org.apache.lucene.search.DocIdSetIterator;
import org.apache.lucene.search.IndexSearcher;
import org.apache.lucene.search.Query;
import org.apache.lucene.search.ScoreMode;
import org.apache.lucene.search.Scorer;
import org.apache.lucene.search.Weight;
import org.apache.lucene.search.join.BitSetProducer;
import org.apache.lucene.util.BitSet;
import org.apache.lucene.util.FixedBitSet;

/**
 * Finds the documents of a shard that are open to everyone and counts fields and terms over them.
 */
final class PublicDocuments {

    private final Query open;
    private final BitSetProducer roots;
    private final PublicStatisticsCache cache;

    /**
     * Creates the view.
     *
     * @param open the query matching the root documents open to everyone
     * @param roots the root documents of the index, or null when the index has no nested documents
     * @param cache the node's cache
     */
    PublicDocuments(Query open, BitSetProducer roots, PublicStatisticsCache cache) {
        this.open = open;
        this.roots = roots;
        this.cache = cache;
    }

    /**
     * Returns the open documents of a segment.
     *
     * @param leaf the segment
     * @return the open documents
     * @throws IOException if the segment cannot be read
     */
    PublicSegment segment(LeafReaderContext leaf) throws IOException {
        return cache.segment(leaf, open, () -> load(leaf));
    }

    /**
     * Counts a term over the open documents of a segment.
     *
     * @param leaf the segment
     * @param term the term
     * @return the document count and the occurrence count
     * @throws IOException if the segment cannot be read
     */
    long[] term(LeafReaderContext leaf, Term term) throws IOException {
        PublicSegment segment = segment(leaf);
        return cache.term(segment, term, () -> segment.term(leaf.reader(), term));
    }

    private PublicSegment load(LeafReaderContext leaf) throws IOException {
        IndexSearcher searcher = new IndexSearcher(ReaderUtil.getTopLevelContext(leaf));
        searcher.setQueryCache(null);
        Weight weight = searcher.createWeight(searcher.rewrite(open), ScoreMode.COMPLETE_NO_SCORES, 1f);
        FixedBitSet documents = new FixedBitSet(leaf.reader().maxDoc());
        Scorer scorer = weight.scorer(leaf);
        if (scorer == null) {
            return new PublicSegment(documents);
        }
        BitSet rootDocuments = roots == null ? null : roots.getBitSet(leaf);
        DocIdSetIterator matches = scorer.iterator();
        for (int doc = matches.nextDoc(); doc != DocIdSetIterator.NO_MORE_DOCS; doc = matches.nextDoc()) {
            if (rootDocuments == null) {
                documents.set(doc);
            } else if (rootDocuments.get(doc)) {
                int previousRoot = doc == 0 ? -1 : rootDocuments.prevSetBit(doc - 1);
                documents.set(previousRoot + 1, doc + 1);
            }
        }
        return new PublicSegment(documents);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof PublicDocuments that && open.equals(that.open);
    }

    @Override
    public int hashCode() {
        return Objects.hash(open);
    }

    @Override
    public String toString() {
        return open.toString();
    }
}
