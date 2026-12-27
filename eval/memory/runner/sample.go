package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

type PacketEvidence struct {
	Page    string `json:"page"`
	PageID  string `json:"page_id"`
	Snippet string `json:"snippet"`
}

type PacketItem struct {
	ID        string           `json:"id"`
	Statement string           `json:"statement"`
	Category  string           `json:"category"`
	Scope     string           `json:"scope"`
	Truth     ClaimTruth       `json:"truth"`
	Evidence  []PacketEvidence `json:"evidence"`
}

type ClaimsReviewPacket struct {
	GeneratedAt  string       `json:"generated_at"`
	Instructions string       `json:"instructions"`
	Items        []PacketItem `json:"items"`
}

// runSample 为 agent 检查类断言生成 packets/claims-review.json。
func runSample(ctx context.Context, app *App, limit int) (*ClaimsReviewPacket, error) {
	claims, err := readClaimAssets(filepath.Join(app.AssetsDir, "claims.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("read claims: %w", err)
	}
	selected := make([]ClaimAsset, 0, len(claims))
	for _, claim := range claims {
		if strings.EqualFold(strings.TrimSpace(claim.Check.Type), "agent") {
			selected = append(selected, claim)
		}
	}
	if limit > 0 && len(selected) > limit {
		selected = selected[:limit]
	}
	packet := &ClaimsReviewPacket{
		GeneratedAt:  app.Now.UTC().Format(time.RFC3339),
		Instructions: "workflows/accuracy.md",
		Items:        []PacketItem{},
	}
	for _, claim := range selected {
		hits, err := app.Client.searchPages(ctx, claim.Statement, 5)
		if err != nil {
			return nil, fmt.Errorf("sample %s: %w", claim.ID, err)
		}
		evidence := make([]PacketEvidence, 0, len(hits))
		for _, hit := range hits {
			evidence = append(evidence, PacketEvidence{
				Page:    hit.pageName(),
				PageID:  hit.pageID(),
				Snippet: hit.Snippet,
			})
		}
		packet.Items = append(packet.Items, PacketItem{
			ID:        claim.ID,
			Statement: claim.Statement,
			Category:  claim.Category,
			Scope:     claim.Scope,
			Truth:     claim.Truth,
			Evidence:  evidence,
		})
	}
	if err := writeJSONFile(filepath.Join(app.RunDir, "packets", "claims-review.json"), packet); err != nil {
		return nil, err
	}
	return packet, nil
}
