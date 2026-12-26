package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthEndpoint(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	newRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "ragchat-go-worker") {
		t.Fatalf("unexpected health body: %s", rec.Body.String())
	}
}

func TestProcessBatchPiiAndHash(t *testing.T) {
	payload := ProcessRequest{
		ChunkSize:          120,
		ChunkOverlap:       20,
		EnablePiiRedaction: true,
		Documents: []ProcessDocInput{
			{
				Filename: "policy.md",
				Page:     2,
				Content:  "# Auth Guide\nContact alice@example.com or 555-234-5678 for OAuth configuration details.",
			},
			{
				Filename: "notes.txt",
				Content:  "Zero secrets here. Just architecture notes about Qdrant and Redis.",
			},
		},
	}

	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/v1/process", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	newRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	var resp ProcessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if len(resp.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(resp.Results))
	}
	if resp.Results[0].Redactions < 2 {
		t.Fatalf("expected at least 2 PII redactions, got %d", resp.Results[0].Redactions)
	}
	if len(resp.Results[0].Hash) != 64 {
		t.Fatalf("expected 64-char sha256 hash, got %s", resp.Results[0].Hash)
	}
	if len(resp.Results[0].Chunks) == 0 || !strings.Contains(resp.Results[0].Chunks[0].PageContent, "[REDACTED_EMAIL]") {
		t.Fatalf("expected redacted chunk header, got %+v", resp.Results[0].Chunks)
	}
}

func TestBM25ScoringOrder(t *testing.T) {
	payload := BM25Request{
		Query: "postgresql read only transaction",
		Limit: 2,
		Documents: []BM25Doc{
			{ID: "doc-a", Content: "Baking recipes with flour and sugar"},
			{ID: "doc-b", Content: "PostgreSQL read only transaction isolation and connection pooling"},
			{ID: "doc-c", Content: "PostgreSQL backups"},
		},
	}

	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/v1/bm25", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	newRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	var resp BM25Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if len(resp.Hits) != 2 || resp.Hits[0].ID != "doc-b" {
		t.Fatalf("expected doc-b first, got %+v", resp.Hits)
	}
}

func TestBM25ZeroMatchReturnsEmptyArrayAndRejectsOversizedBatch(t *testing.T) {
	payload := BM25Request{
		Query: "quantum entanglement",
		Limit: 5,
		Documents: []BM25Doc{
			{ID: "doc-1", Content: "PostgreSQL connection pooling"},
		},
	}
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/v1/bm25", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	newRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"hits":[]`) {
		t.Fatalf("expected empty JSON array hits:[], got %s", rec.Body.String())
	}

	tooMany := BM25Request{
		Query:     "test",
		Documents: make([]BM25Doc, 5001),
	}
	bigBody, _ := json.Marshal(tooMany)
	reqBig := httptest.NewRequest(http.MethodPost, "/v1/bm25", bytes.NewReader(bigBody))
	recBig := httptest.NewRecorder()
	newRouter().ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >5000 docs, got %d", recBig.Code)
	}
}

func TestSplitChunksSmallChunkClampsOverlap(t *testing.T) {
	chunks := splitChunks(strings.Repeat("word ", 60), "small.txt", 1, "", 100, 999)
	if len(chunks) < 2 {
		t.Fatalf("expected multiple chunks with clamped overlap, got %d", len(chunks))
	}
}

func TestSplitChunksClampsTinyChunkSizeAndMaxChunks(t *testing.T) {
	huge := strings.Repeat("a", 600_000)
	chunks := splitChunks(huge, "huge.txt", 1, "", 1, 0)
	if len(chunks) > maxChunksPerDoc {
		t.Fatalf("expected at most %d chunks, got %d", maxChunksPerDoc, len(chunks))
	}
	if len(chunks) != maxChunksPerDoc {
		t.Fatalf("expected clamped chunk size 100 to cap at %d chunks, got %d", maxChunksPerDoc, len(chunks))
	}
}

func TestRedactPIIApiKeysAndAmexAndMaxBytes413(t *testing.T) {
	redacted, count := redactPII("Key sk-abcdefghijklmnopqrstuvwxyz1234 and card 3782 822463 10005")
	if count != 2 {
		t.Fatalf("expected 2 redactions, got %d (%s)", count, redacted)
	}
	if !strings.Contains(redacted, "[REDACTED_KEY]") || !strings.Contains(redacted, "[REDACTED_CARD]") {
		t.Fatalf("expected key and card redaction, got %s", redacted)
	}

	oversized := `{"documents":[{"filename":"a.txt","content":"` + strings.Repeat("x", (16<<20)+1024) + `"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/process", strings.NewReader(oversized))
	rec := httptest.NewRecorder()
	newRouter().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >16MB body, got %d", rec.Code)
	}
}

func TestRedactPIIPhoneBoundariesAndNoNumericCorruption(t *testing.T) {
	input := "Timestamp 1732870000, Order 17328700005, Call (415) 555-0199 or +1-415-555-0199"
	redacted, count := redactPII(input)
	if count != 2 {
		t.Fatalf("expected 2 phone redactions, got %d (%s)", count, redacted)
	}
	expected := "Timestamp 1732870000, Order 17328700005, Call [REDACTED_PHONE] or [REDACTED_PHONE]"
	if redacted != expected {
		t.Fatalf("expected %q, got %q", expected, redacted)
	}
}

func TestProcessBlankDocumentReturnsEmptyChunksArray(t *testing.T) {
	payload := ProcessRequest{
		Documents: []ProcessDocInput{{Filename: "empty.txt", Content: "   \n\t  "}},
	}
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/v1/process", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	newRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"chunks":[]`) {
		t.Fatalf("expected empty JSON array chunks:[], got %s", rec.Body.String())
	}
}

func TestProcessRedactsSectionPII(t *testing.T) {
	payload := ProcessRequest{
		EnablePiiRedaction: true,
		Documents: []ProcessDocInput{{
			Filename: "mail.txt",
			Section:  "Contact bob@example.com / 123-45-6789",
			Content:  "Body text",
		}},
	}
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/v1/process", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	newRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var resp ProcessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if resp.Results[0].Redactions != 2 {
		t.Fatalf("expected 2 section redactions, got %d", resp.Results[0].Redactions)
	}
	ch := resp.Results[0].Chunks[0]
	if strings.Contains(ch.Section, "bob@example.com") || strings.Contains(ch.Section, "123-45-6789") {
		t.Fatalf("section leaked PII: %s", ch.Section)
	}
	if strings.Contains(ch.PageContent, "bob@example.com") || strings.Contains(ch.PageContent, "123-45-6789") {
		t.Fatalf("pageContent header leaked PII: %s", ch.PageContent)
	}
}

func TestRedactPIIApiKeyContainingDigitsNotSplit(t *testing.T) {
	out, cnt := redactPII("Key1: sk-proj-123-45-6789-supersecretkeyvalue Key2: sk-1234567890123456-supersecretkeyvalue")
	if cnt != 2 {
		t.Fatalf("expected 2 redactions, got %d (%s)", cnt, out)
	}
	if strings.Contains(out, "supersecret") || strings.Contains(out, "sk-") {
		t.Fatalf("API key leaked partial characters: %s", out)
	}
}

func TestBM25FiltersQuestionStopwords(t *testing.T) {
	req := BM25Request{
		Query: "How does this work?",
		Documents: []BM25Doc{
			{ID: "stoponly", Content: "how does this can should where what which who"},
			{ID: "real", Content: "AlphaEngine work architecture"},
		},
		Limit: 10,
	}
	hits := scoreBM25(req)
	if len(hits) != 1 || hits[0].ID != "real" {
		t.Fatalf("expected only 'real' hit after filtering stopwords, got %+v", hits)
	}
}

func TestSplitChunksSanitizesMultilineAndLongSection(t *testing.T) {
	longSection := "Auth\r\nFlow " + strings.Repeat("X", 100)
	chunks := splitChunks("Body content for section check.", "doc.md", 1, longSection, 500, 50)
	if len(chunks) != 1 {
		t.Fatalf("expected 1 chunk, got %d", len(chunks))
	}
	ch := chunks[0]
	if strings.ContainsAny(ch.Section, "\r\n") {
		t.Fatalf("section must not contain newlines: %q", ch.Section)
	}
	if len([]rune(ch.Section)) > 80 {
		t.Fatalf("section exceeds 80 runes: %d", len([]rune(ch.Section)))
	}
	firstLine := strings.SplitN(ch.PageContent, "\n", 2)[0]
	if !strings.HasSuffix(firstLine, "]") {
		t.Fatalf("header first line malformed: %q", firstLine)
	}
}

func TestRedactPIIGitHubAWSSlackAndFilenameSanitization(t *testing.T) {
	dummyGh := "ghp_" + "1234567890" + "abcdefghij1234567890abcd"
	dummyAws := "AKIA" + "IOSFODNN7EXAMPLE"
	dummySlack := "xoxb-" + "1234567890-" + "1234567890-abcdef123456"
	out, cnt := redactPII("gh=" + dummyGh + " aws=" + dummyAws + " slack=" + dummySlack)
	if cnt != 3 {
		t.Fatalf("expected 3 redactions, got %d (%s)", cnt, out)
	}
	if strings.Contains(out, "ghp_") || strings.Contains(out, "AKIA") || strings.Contains(out, "xoxb-") {
		t.Fatalf("secrets leaked in Go worker redactPII: %s", out)
	}
	chunks := splitChunks("Chunk body text.", "evil\r\nFAKE.md", 1, "General", 500, 50)
	if len(chunks) != 1 {
		t.Fatalf("expected 1 chunk, got %d", len(chunks))
	}
	firstLine := strings.SplitN(chunks[0].PageContent, "\n", 2)[0]
	if strings.ContainsAny(firstLine, "\r\n") || !strings.HasSuffix(firstLine, "]") {
		t.Fatalf("filename CRLF broke header line: %q", firstLine)
	}
}
