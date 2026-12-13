package ai.pipestream.opensearch.acl;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.apache.lucene.document.Document;
import org.apache.lucene.document.Field;
import org.apache.lucene.document.StringField;
import org.apache.lucene.document.TextField;
import org.apache.lucene.index.DirectoryReader;
import org.apache.lucene.index.IndexWriter;
import org.apache.lucene.index.IndexWriterConfig;
import org.apache.lucene.index.NoMergePolicy;
import org.apache.lucene.index.Term;
import org.apache.lucene.search.BooleanClause;
import org.apache.lucene.search.BooleanQuery;
import org.apache.lucene.search.IndexSearcher;
import org.apache.lucene.search.PhraseQuery;
import org.apache.lucene.search.Query;
import org.apache.lucene.search.ScoreDoc;
import org.apache.lucene.search.TermQuery;
import org.apache.lucene.search.join.BitSetProducer;
import org.apache.lucene.search.join.QueryBitSetProducer;
import org.apache.lucene.search.join.ToParentBlockJoinQuery;
import org.apache.lucene.store.ByteBuffersDirectory;
import org.apache.lucene.store.Directory;
import org.junit.jupiter.api.Test;

/**
 * Scores real Lucene indices through {@link PublicStatisticsQuery}: an index of open, restricted and hidden documents
 * must score like one that holds the open documents only.
 */
class PublicStatisticsQueryTest {

    private static final Query OPEN = new TermQuery(new Term("open", "yes"));
    private static final BitSetProducer ROOTS = new QueryBitSetProducer(new TermQuery(new Term("root", "yes")));

    private static final List<Query> QUERIES = List.of(
            new TermQuery(new Term("body", "budget")),
            new TermQuery(new Term("body", "merger")),
            new TermQuery(new Term("body", "holiday")),
            new PhraseQuery("body", "budget", "plan"),
            new BooleanQuery.Builder()
                    .add(new TermQuery(new Term("body", "budget")), BooleanClause.Occur.SHOULD)
                    .add(new TermQuery(new Term("body", "plan")), BooleanClause.Occur.SHOULD)
                    .add(new TermQuery(new Term("body", "merger")), BooleanClause.Occur.SHOULD)
                    .add(new TermQuery(new Term("root", "yes")), BooleanClause.Occur.FILTER)
                    .build(),
            new ToParentBlockJoinQuery(new TermQuery(new Term("section", "budget")), ROOTS, org.apache.lucene.search.join.ScoreMode.Avg));

    private record Doc(String id, String body, boolean open, List<String> sections) {
    }

    private static final List<Doc> OPEN_DOCS = List.of(
            new Doc("open-1", "budget plan for the whole team", true, List.of("budget table", "plan outline")),
            new Doc("open-2", "holiday plan", true, List.of()),
            new Doc("open-3", "budget budget review of the holiday season", true, List.of("budget")),
            new Doc("open-4", "team lunch", true, List.of("menu")));

    private static final List<Doc> RESTRICTED_DOCS = List.of(
            new Doc("restricted-1", "budget merger notes", false, List.of("budget of the merger")),
            new Doc("restricted-2", "merger timeline and holiday cover", false, List.of()));

    private static List<Doc> hidden(int count) {
        List<Doc> docs = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            docs.add(new Doc("hidden-" + i, "budget secret merger merger", false, List.of("budget merger", "secret")));
        }
        return docs;
    }

    private static Directory index(List<List<Doc>> segments) throws IOException {
        Directory directory = new ByteBuffersDirectory();
        try (IndexWriter writer =
                new IndexWriter(directory, new IndexWriterConfig().setMergePolicy(NoMergePolicy.INSTANCE))) {
            for (List<Doc> segment : segments) {
                for (Doc doc : segment) {
                    List<Document> block = new ArrayList<>();
                    for (String section : doc.sections()) {
                        Document child = new Document();
                        child.add(new TextField("section", section, Field.Store.NO));
                        block.add(child);
                    }
                    Document root = new Document();
                    root.add(new StringField("id", doc.id(), Field.Store.YES));
                    root.add(new StringField("root", "yes", Field.Store.NO));
                    root.add(new StringField("open", doc.open() ? "yes" : "no", Field.Store.NO));
                    root.add(new TextField("body", doc.body(), Field.Store.NO));
                    block.add(root);
                    writer.addDocuments(block);
                }
                writer.commit();
            }
        }
        return directory;
    }

    private static List<Doc> concat(List<Doc> first, List<Doc> second) {
        List<Doc> all = new ArrayList<>(first);
        all.addAll(second);
        return all;
    }

    private static Map<String, Float> scores(DirectoryReader reader, Query query, PublicStatisticsCache cache)
            throws IOException {
        IndexSearcher searcher = new IndexSearcher(reader);
        Query scored = cache == null
                ? query
                : new PublicStatisticsQuery(query, new PublicDocuments(OPEN, ROOTS, cache));
        Map<String, Float> scores = new LinkedHashMap<>();
        for (ScoreDoc hit : searcher.search(scored, 1000).scoreDocs) {
            scores.put(searcher.storedFields().document(hit.doc).get("id"), hit.score);
        }
        return scores;
    }

    private static Map<String, Float> openOnly(Map<String, Float> scores) {
        Map<String, Float> open = new LinkedHashMap<>(scores);
        open.keySet().removeIf(id -> id.startsWith("open-") == false);
        return open;
    }

    @Test
    void openDocumentsScoreAsIfNothingElseWereIndexed() throws IOException {
        try (Directory openOnly = index(List.of(OPEN_DOCS));
                Directory mixed = index(List.of(
                        concat(OPEN_DOCS.subList(0, 2), hidden(7)),
                        concat(RESTRICTED_DOCS, OPEN_DOCS.subList(2, 4)),
                        hidden(30)));
                DirectoryReader openReader = DirectoryReader.open(openOnly);
                DirectoryReader mixedReader = DirectoryReader.open(mixed)) {
            assertThat(mixedReader.leaves()).hasSize(3);
            PublicStatisticsCache cache = new PublicStatisticsCache(1000);
            for (Query query : QUERIES) {
                Map<String, Float> expected = scores(openReader, query, null);
                assertThat(openOnly(scores(mixedReader, query, cache))).as(query.toString()).isEqualTo(expected);
                if (expected.isEmpty() == false) {
                    assertThat(openOnly(scores(mixedReader, query, null))).as("stock scores of " + query)
                            .isNotEqualTo(expected);
                }
            }
        }
    }

    @Test
    void hiddenDocumentsNeverChangeAScore() throws IOException {
        try (Directory few = index(List.of(concat(OPEN_DOCS, RESTRICTED_DOCS), hidden(1)));
                Directory many = index(List.of(concat(OPEN_DOCS, RESTRICTED_DOCS), hidden(40), hidden(3)));
                DirectoryReader fewReader = DirectoryReader.open(few);
                DirectoryReader manyReader = DirectoryReader.open(many)) {
            for (long maxTerms : new long[] {0, 1000}) {
                PublicStatisticsCache cache = new PublicStatisticsCache(maxTerms);
                for (Query query : QUERIES) {
                    Map<String, Float> withFew = scores(fewReader, query, cache);
                    Map<String, Float> withMany = scores(manyReader, query, cache);
                    withFew.keySet().removeIf(id -> id.startsWith("hidden-"));
                    withMany.keySet().removeIf(id -> id.startsWith("hidden-"));
                    assertThat(withMany).as(query.toString()).isEqualTo(withFew);
                    assertThat(scores(manyReader, query, cache)).as("cached " + query).containsAllEntriesOf(withMany);
                }
            }
        }
    }

    @Test
    void termsOutsideOpenDocumentsStillScore() throws IOException {
        try (Directory directory = index(List.of(concat(OPEN_DOCS, RESTRICTED_DOCS), hidden(5)));
                DirectoryReader reader = DirectoryReader.open(directory)) {
            Map<String, Float> scores = scores(
                    reader, new TermQuery(new Term("body", "merger")), new PublicStatisticsCache(1000));

            assertThat(scores).containsKeys("restricted-1", "restricted-2");
            assertThat(scores.get("restricted-1")).isGreaterThan(0f);
        }
    }

    @Test
    void indexWithoutOpenDocumentsStillScores() throws IOException {
        try (Directory directory = index(List.of(RESTRICTED_DOCS, hidden(5)));
                DirectoryReader reader = DirectoryReader.open(directory)) {
            for (Query query : QUERIES) {
                assertThat(scores(reader, query, new PublicStatisticsCache(1000)).values())
                        .as(query.toString()).allSatisfy(score -> assertThat(score).isGreaterThan(0f));
            }
        }
    }

    @Test
    void matchesAreUnchanged() throws IOException {
        try (Directory directory = index(List.of(concat(OPEN_DOCS, RESTRICTED_DOCS), hidden(5)));
                DirectoryReader reader = DirectoryReader.open(directory)) {
            for (Query query : QUERIES) {
                assertThat(scores(reader, query, new PublicStatisticsCache(1000)).keySet())
                        .as(query.toString())
                        .containsExactlyInAnyOrderElementsOf(scores(reader, query, null).keySet());
            }
        }
    }

    @Test
    void segmentEntriesAreDroppedWhenTheSegmentCloses() throws IOException {
        PublicStatisticsCache cache = new PublicStatisticsCache(1000);
        try (Directory directory = index(List.of(OPEN_DOCS, hidden(5)))) {
            try (DirectoryReader reader = DirectoryReader.open(directory)) {
                scores(reader, QUERIES.get(0), cache);
                assertThat(cache.segments()).isEqualTo(2);
            }
            assertThat(cache.segments()).isZero();
        }
    }
}
