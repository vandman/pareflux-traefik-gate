// SPDX-License-Identifier: Apache-2.0
// FR: Vérifie les bornes du protocole RESP avant toute allocation volumineuse.
// EN: Verifies RESP protocol limits before any large allocation.
// Called by: go test; Calls: Redis response parser.
package simpleredis

import (
	"bufio"
	"strings"
	"testing"
)

// TestRedisResponseBounds rejects oversized, overflowing and malformed replies.
// FR: Les petites réponses légitimes restent acceptées, y compris les valeurs binaires.
// EN: Valid small replies remain accepted, including binary values.
// Called by: go test; Calls: readRedisResponse.
func TestRedisResponseBounds(t *testing.T) {
	for _, value := range []string{"$9223372036854775807\r\n", "$65537\r\n", "$-2\r\n", "+" + strings.Repeat("a", 8192) + "\r\n", "+OK\n", "$1\r\nxZZ"} {
		if _, err := readRedisResponse(bufio.NewReader(strings.NewReader(value))); err == nil {
			t.Fatal("invalid response accepted")
		}
	}
	for _, value := range []string{"+OK\r\n", ":1\r\n", "$3\r\na\x00b\r\n", "$0\r\n\r\n", "$65536\r\n" + strings.Repeat("x", 65536) + "\r\n"} {
		if _, err := readRedisResponse(bufio.NewReader(strings.NewReader(value))); err != nil {
			t.Fatal(err)
		}
	}
}
