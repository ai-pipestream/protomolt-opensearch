package ai.pipestream.opensearch.acl;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.function.Function;

import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.xcontent.DeprecationHandler;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.search.builder.SearchSourceBuilder;

/**
 * Looks through every part of a search body, wherever it is nested, for requests that show statistics or terms of
 * documents the caller may not read.
 */
final class SearchSourceInspector {

    private static final int MAX_WRAPPER_DEPTH = 8;
    private static final String ROOT = "";

    private SearchSourceInspector() {
    }

    /**
     * Returns why a search body is refused on ACL protected indices, or null when it is accepted.
     *
     * @param source the search body
     * @param strict whether an index of the search has strict scoring on
     * @param storedScripts returns the source of a stored script by id, or null when there is none
     * @return the reason, or null
     * @throws IOException if the body cannot be read
     */
    static String rejection(SearchSourceBuilder source, boolean strict, Function<String, String> storedScripts)
            throws IOException {
        if (source.profile()) {
            return "profile is not supported on ACL protected indices";
        }
        if (source.searchPipelineSource() != null) {
            return "search pipelines defined in the request are not supported on ACL protected indices";
        }
        if (strict && source.includeNamedQueriesScore()) {
            return "named query scores are not supported with strict scoring";
        }
        try (XContentBuilder builder = XContentFactory.jsonBuilder()) {
            source.toXContent(builder, ToXContent.EMPTY_PARAMS);
            return scan(BytesReference.toBytes(BytesReference.bytes(builder)), strict, storedScripts, 0);
        }
    }

    private static XContentParser parser(byte[] body) throws IOException {
        XContentType format = XContentType.JSON;
        for (XContentType candidate : XContentType.values()) {
            if (candidate.detectedXContent(body, 0, body.length)) {
                format = candidate;
            }
        }
        return format.xContent()
                .createParser(NamedXContentRegistry.EMPTY, DeprecationHandler.IGNORE_DEPRECATIONS, body);
    }

    private static String scan(byte[] body, boolean strict, Function<String, String> storedScripts, int depth)
            throws IOException {
        Deque<String> parents = new ArrayDeque<>();
        String field = ROOT;
        try (XContentParser parser = parser(body)) {
            for (XContentParser.Token token = parser.nextToken(); token != null; token = parser.nextToken()) {
                String rejection = null;
                switch (token) {
                    case FIELD_NAME -> field = parser.currentName();
                    case START_OBJECT -> {
                        rejection = object(field, parents.peek(), strict);
                        parents.push(field);
                    }
                    case END_OBJECT -> field = parents.pop();
                    case VALUE_BOOLEAN -> {
                        if (field.equals("explain") && parser.booleanValue()) {
                            rejection = "explain is not supported on ACL protected indices";
                        }
                    }
                    case VALUE_STRING -> rejection = text(parser, field, parents.peek(), strict, storedScripts, depth);
                    case VALUE_NUMBER -> {
                        if (field.equals("min_doc_count") && parser.doubleValue() == 0.0) {
                            rejection = "min_doc_count 0 is not supported on ACL protected indices";
                        }
                    }
                    default -> {
                    }
                }
                if (rejection != null) {
                    return rejection;
                }
            }
        }
        return null;
    }

    private static String object(String field, String parent, boolean strict) {
        if (field.equals("more_like_this")) {
            return "more_like_this is not supported on ACL protected indices";
        }
        if (strict && field.equals("inner_hits") && "collapse".equals(parent) == false) {
            return "inner_hits are not supported with strict scoring";
        }
        return null;
    }

    private static String text(
            XContentParser parser,
            String field,
            String parent,
            boolean strict,
            Function<String, String> storedScripts,
            int depth) throws IOException {
        if (field.equals("source") || field.equals("script")) {
            return script(parser.text());
        }
        if (field.equals("id") && "script".equals(parent)) {
            return script(storedScripts.apply(parser.text()));
        }
        if (field.equals("query") && "wrapper".equals(parent)) {
            if (depth == MAX_WRAPPER_DEPTH) {
                return "wrapper queries nested this deep are not supported on ACL protected indices";
            }
            return scan(parser.binaryValue(), strict, storedScripts, depth + 1);
        }
        return null;
    }

    private static String script(String source) {
        if (source != null && (source.contains("totalTermFreq") || source.contains("sumTotalTermFreq"))) {
            return "scripts that read term statistics are not supported on ACL protected indices";
        }
        return null;
    }
}
