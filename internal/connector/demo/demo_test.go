package demo_test

import (
	"context"
	"strings"
	"testing"

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/connectortest"
	"github.com/tkingovr/keyphoenix/internal/connector/demo"
)

func TestContract(t *testing.T) { connectortest.Run(t, demo.Connector{}, connector.Target{}) }

func TestEveryRecordIsLabelled(t *testing.T) {
	_, err := demo.Connector{}.Discover(context.Background(), connector.Target{}, func(a connector.Application) error {
		if !strings.Contains(a.DisplayName, "(demo)") || a.SourceCall != "Demonstration data" {
			t.Errorf("%s could be mistaken for a real application", a.DisplayName)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
