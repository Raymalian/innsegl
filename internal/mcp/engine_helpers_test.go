// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
)

// callEngineForTest runs an engine operation directly. The result conversion
// lets the historical fixtures inspect exact field names and classified errors.
func callEngineForTest[In, Out any](ctx context.Context, operation func(context.Context, In) (Out, error), args map[string]any) (*engineTestResult, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	var in In
	if decodeErr := json.Unmarshal(raw, &in); decodeErr != nil {
		return nil, decodeErr
	}
	out, err := operation(ctx, in)
	result := &engineTestResult{}
	var value any = out
	if err != nil {
		classified := Classify(err)
		result.IsError = true
		result.Detail = classified.Error()
		value = classified
	}
	raw, err = json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return result, json.Unmarshal(raw, &result.StructuredContent)
}

type engineTestResult struct {
	StructuredContent any
	Detail            string
	IsError           bool
}
