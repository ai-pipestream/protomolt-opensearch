package ai.pipestream.opensearch.acl;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.opensearch.common.io.stream.BytesStreamOutput;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.common.ParsingException;
import org.opensearch.core.common.io.stream.NamedWriteableAwareStreamInput;
import org.opensearch.core.common.io.stream.NamedWriteableRegistry;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.xcontent.DeprecationHandler;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.index.query.AbstractQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilderVisitor;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.SearchModule;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.apache.lucene.search.BooleanClause;

class PublicStatisticsQueryBuilderTest {

    private static final AclFilterPlugin PLUGIN = new AclFilterPlugin(Settings.EMPTY);
    private static final SearchModule SEARCH = new SearchModule(Settings.EMPTY, List.of(PLUGIN));
    private static final StrictScoring SCORING = new StrictScoring(Settings.EMPTY);

    private static PublicStatisticsQueryBuilder wrapped() {
        return new PublicStatisticsQueryBuilder(
                QueryBuilders.boolQuery()
                        .must(QueryBuilders.matchQuery("body", "budget plan"))
                        .filter(QueryBuilders.termQuery("tag", "plan")),
                SCORING);
    }

    @Test
    void travelsBetweenNodes() throws IOException {
        PublicStatisticsQueryBuilder original = wrapped().boost(2f).queryName("scored");
        BytesStreamOutput out = new BytesStreamOutput();
        out.writeNamedWriteable(original);

        try (StreamInput in = new NamedWriteableAwareStreamInput(
                out.bytes().streamInput(), new NamedWriteableRegistry(SEARCH.getNamedWriteables()))) {
            QueryBuilder read = in.readNamedWriteable(QueryBuilder.class);

            assertThat(read).isEqualTo(original);
            assertThat(read.boost()).isEqualTo(2f);
            assertThat(read.queryName()).isEqualTo("scored");
        }
    }

    @Test
    void readsBackItsOwnRequestBody() throws IOException {
        SearchSourceBuilder source = new SearchSourceBuilder().query(wrapped().boost(3f).queryName("scored"));

        try (XContentParser parser = XContentType.JSON.xContent().createParser(
                new NamedXContentRegistry(SEARCH.getNamedXContents()),
                DeprecationHandler.THROW_UNSUPPORTED_OPERATION,
                source.toString())) {
            assertThat(SearchSourceBuilder.fromXContent(parser).query()).isEqualTo(source.query());
        }
    }

    @Test
    void refusesABodyWithoutQuery() throws IOException {
        try (XContentParser parser = XContentType.JSON.xContent().createParser(
                new NamedXContentRegistry(SEARCH.getNamedXContents()),
                DeprecationHandler.THROW_UNSUPPORTED_OPERATION,
                "{\"" + PublicStatisticsQueryBuilder.NAME + "\":{\"boost\":2.0}}")) {
            assertThatThrownBy(() -> AbstractQueryBuilder.parseInnerQueryBuilder(parser))
                    .isInstanceOf(ParsingException.class)
                    .hasMessageContaining("requires a [query]");
        }
    }

    @Test
    void visitorsReachTheWrappedQuery() {
        List<String> names = new ArrayList<>();
        QueryBuilderVisitor visitor = new QueryBuilderVisitor() {
            @Override
            public void accept(QueryBuilder query) {
                names.add(query.getName());
            }

            @Override
            public QueryBuilderVisitor getChildVisitor(BooleanClause.Occur occur) {
                return this;
            }
        };

        wrapped().visit(visitor);

        assertThat(names).containsExactly(PublicStatisticsQueryBuilder.NAME, "bool", "match", "term");
    }
}
