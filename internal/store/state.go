// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package store

import "time"

// TouchInterval is how far behind last_used_at may fall before a call
// writes it again.
const TouchInterval = time.Minute

// NextReason is a connection's reason after a move, the rule both adapters
// apply (specs/005-store-and-sealing.md). A move to StateConnected clears
// it. A move to StateNeedsReconnect sets the reason given, and keeps the
// current one when none is given, so a reconnect again keeps a reason it
// had. Every other move keeps it. Connections.Refuse sets the reason it is
// given.
func NextReason(to State, current, given string) string {
	switch {
	case to == StateConnected:
		return ""
	case given != "" && to == StateNeedsReconnect:
		return given
	}
	return current
}

// AfterRefusal is a connection's state after the other service refused its
// credential, the rule both adapters apply: a connected one needs its sign-in
// or its key again, and any other keeps its state, so the confirm of one
// pending for a reconnect still applies.
func AfterRefusal(from State) State {
	if from == StateConnected {
		return StateNeedsReconnect
	}
	return from
}

// AfterSignIn is the state a reconnecting connection returns to when its
// sign-in ends with no confirm, the rule both adapters apply: the one it left,
// which its reason tells.
func AfterSignIn(reason string) State {
	if reason != "" {
		return StateNeedsReconnect
	}
	return StateConnected
}
