// Package tokenizer provides token counting for the Context Budget feature.
//
// Primary: uses github.com/pkoukk/tiktoken-go with cl100k_base encoding
// (~95-98% accuracy on Claude models, which use a closely related BPE vocabulary).
//
// Fallback: len([]byte(text)) / 4 if tiktoken fails to load.
//
// Every result includes a Confidence field:
//   - "measured"  — tiktoken was used
//   - "estimated" — bytes/4 fallback
//
// This is a port of src/tokenizer.mjs from the Node.js implementation.
package tokenizer

import (
	"sync"

	tiktoken "github.com/pkoukk/tiktoken-go"
)

// Confidence indicates how token counts were computed.
type Confidence string

const (
	// Measured means tiktoken BPE tokenization was used.
	Measured Confidence = "measured"
	// Estimated means the bytes/4 fallback was used.
	Estimated Confidence = "estimated"
)

// Result holds a token count and how it was determined.
type Result struct {
	Tokens     int        `json:"tokens"`
	Confidence Confidence `json:"confidence"`
}

// counter is the internal interface satisfied by both tiktoken and the fallback.
type counter interface {
	count(text string) int
}

// tiktokenCounter wraps a *tiktoken.Tiktoken.
type tiktokenCounter struct {
	enc *tiktoken.Tiktoken
}

func (t *tiktokenCounter) count(text string) int {
	if text == "" {
		return 0
	}
	return len(t.enc.Encode(text, nil, nil))
}

// fallbackCounter uses the bytes/4 heuristic (~75-85% accurate for English).
type fallbackCounter struct{}

func (f *fallbackCounter) count(text string) int {
	b := len([]byte(text))
	result := b / 4
	if b%4 != 0 {
		result++
	}
	return result
}

// ── Lazy singleton ─────────────────────────────────────────────────────

var (
	once       sync.Once
	theCounter counter
	theMethod  Confidence
)

// init lazily initialises the tokenizer exactly once.
// Called on the first call to CountTokens or GetMethod.
func initOnce() {
	once.Do(func() {
		enc, err := tiktoken.GetEncoding("cl100k_base")
		if err == nil {
			theCounter = &tiktokenCounter{enc: enc}
			theMethod = Measured
			return
		}
		// tiktoken failed to load (network unavailable, etc.) — use fallback.
		theCounter = &fallbackCounter{}
		theMethod = Estimated
	})
}

// CountTokens counts the tokens in text using the best available method.
func CountTokens(text string) Result {
	initOnce()
	if text == "" {
		return Result{Tokens: 0, Confidence: theMethod}
	}
	return Result{
		Tokens:     theCounter.count(text),
		Confidence: theMethod,
	}
}

// GetMethod returns the active counting method.
func GetMethod() Confidence {
	initOnce()
	return theMethod
}
