package ai.pipestream.opensearch.acl;

import java.io.IOException;
import java.util.concurrent.ConcurrentHashMap;

import org.apache.lucene.index.LeafReader;
import org.apache.lucene.index.NumericDocValues;
import org.apache.lucene.index.PostingsEnum;
import org.apache.lucene.index.Term;
import org.apache.lucene.index.Terms;
import org.apache.lucene.index.TermsEnum;
import org.apache.lucene.search.DocIdSetIterator;
import org.apache.lucene.util.FixedBitSet;
import org.apache.lucene.util.SmallFloat;

/**
 * The documents of one segment that are open to everyone, with the field and term counts taken over them only.
 */
final class PublicSegment {

    private static final long[] NONE = {0L, 0L};

    private final Object identity = new Object();
    private final FixedBitSet documents;
    private final int count;
    private final ConcurrentHashMap<String, long[]> fields = new ConcurrentHashMap<>();

    /**
     * Creates the segment view.
     *
     * @param documents the open documents of the segment, nested children included
     */
    PublicSegment(FixedBitSet documents) {
        this.documents = documents;
        this.count = documents.cardinality();
    }

    /**
     * Returns how many documents of the segment are open to everyone.
     *
     * @return the number of open documents
     */
    int count() {
        return count;
    }

    /**
     * Returns the object that stands for this segment view in cache keys.
     *
     * @return the identity
     */
    Object identity() {
        return identity;
    }

    private boolean all() {
        return count == documents.length();
    }

    /**
     * Counts the open documents that hold the field and their summed field length.
     *
     * @param reader the segment reader
     * @param field the field name
     * @return the document count and the summed length
     * @throws IOException if the segment cannot be read
     */
    long[] field(LeafReader reader, String field) throws IOException {
        long[] known = fields.get(field);
        if (known == null) {
            known = countField(reader, field);
            fields.put(field, known);
        }
        return known;
    }

    private long[] countField(LeafReader reader, String field) throws IOException {
        Terms terms = reader.terms(field);
        if (terms == null || count == 0) {
            return NONE;
        }
        if (all()) {
            return new long[] {terms.getDocCount(), terms.getSumTotalTermFreq()};
        }
        NumericDocValues norms = reader.getNormValues(field);
        if (norms == null) {
            return new long[] {count, count};
        }
        long holders = 0;
        long length = 0;
        for (int doc = norms.nextDoc(); doc != DocIdSetIterator.NO_MORE_DOCS; doc = norms.nextDoc()) {
            if (documents.get(doc)) {
                holders++;
                length += SmallFloat.byte4ToInt((byte) norms.longValue());
            }
        }
        return new long[] {holders, Math.max(length, holders)};
    }

    /**
     * Counts the open documents that contain the term and its occurrences in them.
     *
     * @param reader the segment reader
     * @param term the term
     * @return the document count and the occurrence count
     * @throws IOException if the segment cannot be read
     */
    long[] term(LeafReader reader, Term term) throws IOException {
        if (count == 0) {
            return NONE;
        }
        Terms terms = reader.terms(term.field());
        if (terms == null) {
            return NONE;
        }
        TermsEnum termsEnum = terms.iterator();
        if (termsEnum.seekExact(term.bytes()) == false) {
            return NONE;
        }
        if (all()) {
            return new long[] {termsEnum.docFreq(), termsEnum.totalTermFreq()};
        }
        long holders = 0;
        long occurrences = 0;
        PostingsEnum postings = termsEnum.postings(null, PostingsEnum.FREQS);
        for (int doc = postings.nextDoc(); doc != DocIdSetIterator.NO_MORE_DOCS; doc = postings.nextDoc()) {
            if (documents.get(doc)) {
                holders++;
                occurrences += postings.freq();
            }
        }
        return new long[] {holders, occurrences};
    }
}
