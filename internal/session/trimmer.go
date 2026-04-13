// trimmer.go — Port of src/trim-images.mjs.
//
// TrimImages replaces image content blocks in a session JSONL file with
// [image redacted] text placeholders. The file is modified in-place.
// Everything that is not an image block is left untouched.
package session

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// TrimResult is returned by TrimImages.
type TrimResult struct {
	Redacted   int
	SavedBytes int
}

// TrimImages reads inputPath, strips every image block, and writes the result
// back to the same path. It mirrors the behaviour of trim-images.mjs.
func TrimImages(inputPath string) (*TrimResult, error) {
	raw, err := os.ReadFile(inputPath)
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}

	lines := strings.Split(string(raw), "\n")
	redacted := 0

	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = line
		if strings.TrimSpace(line) == "" {
			continue
		}

		var obj map[string]interface{}
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			// Keep malformed lines as-is
			continue
		}

		msg, ok := obj["message"].(map[string]interface{})
		if !ok {
			continue
		}
		content, ok := msg["content"].([]interface{})
		if !ok {
			continue
		}

		changed := false
		newContent := make([]interface{}, len(content))
		for j, rawBlock := range content {
			block, ok := rawBlock.(map[string]interface{})
			if !ok {
				newContent[j] = rawBlock
				continue
			}

			if isImageBlock(block) {
				changed = true
				redacted++
				newContent[j] = map[string]interface{}{
					"type": "text",
					"text": "[image redacted]",
				}
				continue
			}

			// Also catch tool_result blocks that contain image content
			if strField(block, "type") == "tool_result" {
				inner, ok := block["content"].([]interface{})
				if ok && hasImageBlock(inner) {
					changed = true
					redacted++
					newInner := make([]interface{}, len(inner))
					for k, rawInner := range inner {
						innerBlock, ok := rawInner.(map[string]interface{})
						if ok && isImageBlock(innerBlock) {
							newInner[k] = map[string]interface{}{
								"type": "text",
								"text": "[image redacted]",
							}
						} else {
							newInner[k] = rawInner
						}
					}
					newBlock := copyMap(block)
					newBlock["content"] = newInner
					newContent[j] = newBlock
					continue
				}
			}

			newContent[j] = rawBlock
		}

		if !changed {
			continue
		}

		newMsg := copyMap(msg)
		newMsg["content"] = newContent
		newObj := copyMap(obj)
		newObj["message"] = newMsg

		b, err := json.Marshal(newObj)
		if err != nil {
			// If we can't marshal, keep original line
			continue
		}
		out[i] = string(b)
	}

	result := strings.Join(out, "\n")
	savedBytes := len(raw) - len(result)

	if err := os.WriteFile(inputPath, []byte(result), 0644); err != nil {
		return nil, fmt.Errorf("write output: %w", err)
	}

	return &TrimResult{
		Redacted:   redacted,
		SavedBytes: savedBytes,
	}, nil
}

// isImageBlock returns true when a content block is an image (either by type
// or by having a base64 source), matching the JS logic:
//
//	block?.type === "image" || block?.source?.type === "base64"
func isImageBlock(block map[string]interface{}) bool {
	if strField(block, "type") == "image" {
		return true
	}
	if source, ok := block["source"].(map[string]interface{}); ok {
		if strField(source, "type") == "base64" {
			return true
		}
	}
	return false
}

// hasImageBlock returns true if any block in the slice is an image block.
func hasImageBlock(blocks []interface{}) bool {
	for _, raw := range blocks {
		if b, ok := raw.(map[string]interface{}); ok {
			if isImageBlock(b) {
				return true
			}
		}
	}
	return false
}
