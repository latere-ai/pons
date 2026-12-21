// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

// Package store is the contract of specs/005-store-and-sealing.md: every
// fact Pons must not lose, behind one interface with two adapters, the
// memory store of internal/store/memory and the Postgres store of
// internal/store/postgres, held to one suite in internal/store/storetest.
//
// A credential reaches an adapter sealed and leaves it sealed. No adapter
// is handed a Sealer, so neither can open what it holds; Sealer.Open is
// called by the code that places a credential in a request and by nothing
// else.
package store

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"time"

	"latere.ai/x/pkg/statemachine"
)

// The errors an adapter answers with. A handler maps each to the error of
// its route; none carries a value of the row.
var (
	// ErrNotFound is a row that does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrNameTaken is a name the owner already holds.
	ErrNameTaken = errors.New("store: the owner holds that name")
	// ErrLimitReached is a connection or an added connector past its
	// owner's cap.
	ErrLimitReached = errors.New("store: the owner holds as many as the cap allows")
	// ErrIllegalMove is a pair of states that is not a step of
	// ConnectionTable, or a start it does not have. It is answered before
	// any statement, and wraps statemachine.ErrIllegalTransition.
	ErrIllegalMove = fmt.Errorf("store: the move is not a step of the connection's lifecycle: %w", statemachine.ErrIllegalTransition)
	// ErrStateMoved is a record no longer in the state a write needs, such
	// as a connection no longer in the state a move is from. It wraps
	// statemachine.ErrIllegalTransition.
	ErrStateMoved = fmt.Errorf("store: the record is no longer in that state: %w", statemachine.ErrIllegalTransition)
	// ErrVersionMoved is a refresh that lost to a newer credential.
	ErrVersionMoved = errors.New("store: the credential's version moved")
	// ErrInUse is an added connector a connection still uses.
	ErrInUse = errors.New("store: a connection uses the connector")
	// ErrKeyTaken is an idempotency key the subject already used.
	ErrKeyTaken = errors.New("store: the idempotency key is taken")
)

// Store is the one store a server runs on.
type Store interface {
	// Tx runs fn in one transaction that commits all or nothing. An error
	// fn returns rolls it back and is returned.
	Tx(ctx context.Context, fn func(Tx) error) error
	// Tx is the same methods outside a transaction, each call its own.
	Tx
	// Ready answers whether the store can serve, within its own bound.
	Ready(ctx context.Context) error
	// Close releases what the store holds.
	Close() error
}

// Tx is every table, inside or outside a transaction.
type Tx interface {
	Connectors() Connectors // the connectors a person added
	Connections() Connections
	Credentials() Credentials
	Flows() Flows
	Registrations() Registrations
	Calls() Calls
	Idempotency() Idempotency
	Rotation() Rotation // the sealed values of every table, by key
}

// State is a connection's state.
type State string

// The states of specs/002-objects.md.
const (
	StatePending        State = "pending"
	StateConnected      State = "connected"
	StateNeedsReconnect State = "needs_reconnect"
)

// The reasons a credential stopped working.
const (
	ReasonRefreshRefused    = "refresh_refused"
	ReasonRevoked           = "revoked"
	ReasonCredentialRefused = "credential_refused"
)

// Connector is a connector added by its address (specs/006-catalog.md,
// specs/016-connectors-added-for-others.md). A catalog connector has no
// row.
type Connector struct {
	ID          string
	Owner       string
	Name        string
	Title       string
	Description string
	Icon        string
	Kind        string
	URL         string
	Hosts       []string
	// Auth and Tools are the members of the connector's auth and tools,
	// as the catalog package encodes them.
	Auth  jsontext.Value
	Tools jsontext.Value
	// SignIn is what the add found of how the server signs people in, as
	// internal/signin encodes it, and empty for a server that signs nobody
	// in.
	SignIn jsontext.Value
	// Vouched is the authorizer's word, at the add, that someone the
	// installation trusts looked at the server. Disabled is a connector
	// its owner turned off: listed, and connected or called by nobody.
	Vouched  bool
	Disabled bool
	// ClientSecret is the secret of the client registered at the server
	// for a vouched-for connector, sealed under ConnectorClientBinding,
	// and zero when it has none.
	ClientSecret Sealed
	CreatedAt    time.Time
}

// Connection is one owner's link to one connector (specs/002-objects.md).
// Its address and its marks are derived, not stored.
type Connection struct {
	ID        string
	Owner     string
	Name      string
	Connector string
	Kind      string
	Auth      string
	State     State
	Reason    string
	Account   string
	Scopes    []string
	CreatedBy string
	CreatedAt time.Time
	UpdatedAt time.Time
	// LastUsedAt and ExpiresAt are zero when unknown.
	LastUsedAt time.Time
	ExpiresAt  time.Time
}

// Account is what the other service says a connection acts as.
type Account struct {
	Account   string
	Scopes    []string
	ExpiresAt time.Time // zero when unknown
}

// Filter narrows a list of connections. Owners is the owners whose
// connections are listed, and an empty Owners lists none. Connector and
// State narrow further when set.
type Filter struct {
	Owners    []string
	Connector string
	State     State
}

// Page is one page of a list: at most Limit rows, newest first by id, after
// the id Cursor names. An empty Cursor starts at the newest.
type Page struct {
	Limit  int
	Cursor string
}

// Connectors are the connectors people added.
type Connectors interface {
	// Create inserts an added connector: ErrNameTaken when its owner holds
	// one of that name, and ErrLimitReached when its owner holds max
	// already. max of 0 is no cap. The count and the insert are made under
	// one transaction-level lock on the owner.
	Create(ctx context.Context, c Connector, max int) error
	// Update writes what an edit changes: the title, the description, the
	// icon, auth, tools, disabled and the client secret. The owner, the
	// name, the kind, the url, the hosts, vouched and what the add found
	// stay: ErrNotFound.
	Update(ctx context.Context, c Connector) error
	// Get reads one by id: ErrNotFound.
	Get(ctx context.Context, id string) (Connector, error)
	// Lock is Get inside a transaction that holds the connector until it
	// ends, so what is written next is decided from the row as it is.
	Lock(ctx context.Context, id string) (Connector, error)
	// List is the connectors of the owners, newest first. An empty owners
	// lists none.
	List(ctx context.Context, owners []string, p Page) (cs []Connector, next string, err error)
	// Delete removes one: ErrNotFound, and ErrInUse while a connection
	// names it. A connection to an added connector is created in a
	// transaction that holds the connector by Lock, so none is left naming
	// a connector that is gone.
	Delete(ctx context.Context, id string) error
}

// Connections are the connections of every owner.
type Connections interface {
	// Create inserts a connection in StatePending or StateConnected:
	// ErrNameTaken, and ErrLimitReached when its owner holds max already.
	// max of 0 is no cap. The count and the insert are made under one
	// transaction-level lock on the owner.
	Create(ctx context.Context, c Connection, max int) error
	// Get reads one by id: ErrNotFound.
	Get(ctx context.Context, id string) (Connection, error)
	// List is one page of the connections the filter admits.
	List(ctx context.Context, f Filter, p Page) (cs []Connection, next string, err error)
	// Rename changes the name: ErrNotFound, ErrNameTaken.
	Rename(ctx context.Context, id, name string) error
	// Move changes the state from from to to, in one statement that
	// matches only while the row is in from: ErrIllegalMove before any
	// statement when from to is not a step of ConnectionTable,
	// ErrStateMoved when the row is no longer in from, ErrNotFound. A move
	// to StateNeedsReconnect sets the reason, keeping the current one when
	// none is given; a move to StateConnected clears it; any other keeps
	// it.
	Move(ctx context.Context, id string, from, to State, reason string) error
	// Refuse records that the other service refused the connection's
	// credential of a version, with the reason, and answers the state it
	// leaves the connection in: AfterRefusal of the one it was in. The
	// version is held from its check to the write, so the refusal of a
	// credential that a newer one replaced changes nothing:
	// ErrVersionMoved. ErrNotFound for a connection with no credential.
	Refuse(ctx context.Context, id string, version int64, reason string) (State, error)
	// Describe writes the account, the scopes and the expiry.
	Describe(ctx context.Context, id string, a Account) error
	// Touch writes last_used_at only when it is empty or more than a
	// minute behind at, in one statement that reads nothing.
	Touch(ctx context.Context, id string, at time.Time) error
	// Delete removes the connection with its credential and its flow, in
	// one transaction: ErrNotFound.
	Delete(ctx context.Context, id string) error
	// Settle ends a pending connection whose sign-in is over. One that never
	// held a credential is removed, and one being reconnected returns to
	// the state it left, by AfterSignIn. The connection is held from the
	// check to the write, so one that is no longer pending, or whose
	// sign-in was started again and has a flow, is left as it is:
	// ErrStateMoved. ErrNotFound.
	Settle(ctx context.Context, id string) error
	// PendingWithoutFlow is the ids of up to limit pending connections that
	// have no flow and last changed before before, the longest ago first:
	// the ones whose sign-in is over and that nothing settled.
	PendingWithoutFlow(ctx context.Context, before time.Time, limit int) ([]string, error)
	// CountByState counts every owner's connections per state.
	CountByState(ctx context.Context) (map[State]int64, error)
	// InUse reports whether a connection names the connector reference.
	InUse(ctx context.Context, connector string) (bool, error)
	// CountByConnector counts the connections of every owner that name
	// each connector reference, in one statement; a reference no
	// connection names is left out.
	CountByConnector(ctx context.Context, connectors []string) (map[string]int64, error)
}

// Credential kinds.
const (
	KindOAuth             = "oauth"
	KindToken             = "token"
	KindClientCredentials = "client_credentials"
)

// SealedCredential is a connection's credential as it is stored.
type SealedCredential struct {
	Kind   string         // oauth, token or client_credentials
	Meta   jsontext.Value // credentials.meta, in the clear
	Sealed Sealed
}

// Credentials are the sealed credentials of connections.
type Credentials interface {
	// Put writes the credential, adds one to its version and clears the
	// refresh lease. The first Put of a connection writes version 1.
	Put(ctx context.Context, connectionID string, c SealedCredential) (version int64, err error)
	// Get reads it: ErrNotFound.
	Get(ctx context.Context, connectionID string) (c SealedCredential, version int64, err error)
	// ClaimRefresh sets the lease to end lease from now when the row has
	// none or one that lapsed, judged by the store's clock, and reports
	// whether it did and the credential's version.
	ClaimRefresh(ctx context.Context, connectionID string, lease time.Duration) (claimed bool, version int64, err error)
	// CompleteRefresh writes the new credential, adds one to the version
	// and clears the lease, only while the version is fromVersion:
	// ErrVersionMoved otherwise, and nothing is written.
	CompleteRefresh(ctx context.Context, connectionID string, fromVersion int64, sealed SealedCredential) error
	// ReleaseRefresh clears the lease.
	ReleaseRefresh(ctx context.Context, connectionID string) error
	// GrantHolders counts the credentials of kind oauth whose meta records
	// the grant, a connection's and a flow's pending one alike, in one
	// statement, so a confirm that moves a pending credential to its
	// connection is counted once. A grant with no account matches nothing
	// and is answered 0 without a statement.
	GrantHolders(ctx context.Context, g Grant) (int64, error)
}

// Grant is what an authorization server granted one person through one
// client, as a credential's meta records it: the issuer, the client id and
// the account the sign-in read. A server may end the whole grant when any
// token of it is revoked, so a revocation waits for its last holder
// (specs/007-sign-in.md).
type Grant struct {
	Issuer   string
	ClientID string
	Account  string
}

// Flow is a sign-in in progress (specs/002-objects.md, specs/007-sign-in.md).
type Flow struct {
	ID                    string
	Connection            string
	StateHash             []byte // empty once the callback came
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	RevocationEndpoint    string
	IssParameterSupported bool
	ClientID              string
	RedirectURI           string
	Resource              string
	Scopes                []string
	ReturnTo              string
	FinishHash            []byte // empty until the callback came
	Verifier              Sealed
	// Pending is the credential the callback received, not yet the
	// connection's; its Sealed is zero until then.
	Pending   SealedCredential
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Flows are the sign-ins in progress, at most one per connection.
type Flows interface {
	// Put writes a new flow, in the state FlowTable starts in, replacing
	// the live flow of its connection: ErrIllegalMove for a flow that is
	// not in that state.
	Put(ctx context.Context, f Flow) error
	// Get reads the flow of a connection: ErrNotFound.
	Get(ctx context.Context, connectionID string) (Flow, error)
	// ByState reads the flow whose state hash is h: ErrNotFound.
	ByState(ctx context.Context, h []byte) (Flow, error)
	// Answer records the callback on the flow f.ID names: its pending
	// credential, its finish hash and its new time, with the state hash
	// cleared. It matches only while the flow awaits its callback:
	// ErrStateMoved when the flow was answered, ended or replaced since f
	// was read, ErrNotFound when it is gone.
	Answer(ctx context.Context, f Flow) error
	// End sets the time of the flow id names to at and clears its hashes,
	// so no callback or confirm matches it again and the next sweep takes
	// it. It matches only while the flow is in from, the state it was read
	// in: ErrIllegalMove before any statement when from is ended,
	// ErrStateMoved when the flow was answered or ended since, ErrNotFound
	// when it is gone.
	End(ctx context.Context, id string, from FlowStatus, at time.Time) error
	// Delete removes the flow with the id, in any state: ErrStateMoved,
	// changing nothing, when no flow has it any more, because a newer flow
	// replaced it, the sweep took it or it was deleted already.
	Delete(ctx context.Context, id string) error
	// TakeExpired deletes and returns up to limit flows whose time is
	// before now, in one statement, so each reaches one sweeper.
	TakeExpired(ctx context.Context, now time.Time, limit int) ([]Flow, error)
}

// Registration is what an authorization server issued to Pons when Pons
// registered itself there.
type Registration struct {
	Issuer       string
	RedirectURI  string
	ClientID     string
	Secret       Sealed // zero when no secret was issued
	RegisteredAt time.Time
}

// Registrations are kept per issuer and redirect address.
type Registrations interface {
	// Put inserts a registration and answers the one stored: of two
	// replicas that register at once, the first row is kept.
	Put(ctx context.Context, r Registration) (Registration, error)
	// Get reads one: ErrNotFound.
	Get(ctx context.Context, issuer, redirectURI string) (Registration, error)
	// Delete removes one.
	Delete(ctx context.Context, issuer, redirectURI string) error
}

// Call is a record that a call happened (specs/002-objects.md). No field
// holds an argument, a result, a header or a query string.
type Call struct {
	ID         string
	Connection string
	Owner      string
	Connector  string
	Subject    string
	Session    string
	At         time.Time
	DurationMS int64
	Method     string
	Tool       string
	Effect     string
	Refs       int // the count of refs a push updates on a git address; 0 when the call is no push
	Outcome    string
	Status     int // 0 when the connector did not answer
	BytesIn    int64
	BytesOut   int64
}

// Calls are the call records.
type Calls interface {
	// Insert writes one record.
	Insert(ctx context.Context, c Call) error
	// List is one page of a connection's records, newest first.
	List(ctx context.Context, connectionID string, p Page) (cs []Call, next string, err error)
	// Prune deletes up to limit records older than before and says how
	// many.
	Prune(ctx context.Context, before time.Time, limit int) (int, error)
}

// IdempotencyKey is the row a create writes with the object it makes.
type IdempotencyKey struct {
	Subject   string
	Key       string
	Route     string
	Status    int
	Object    string // the id of the object the create made
	CreatedAt time.Time
}

// Idempotency are the idempotency keys of creates.
type Idempotency interface {
	// Put inserts a key: ErrKeyTaken when the subject used it already.
	Put(ctx context.Context, k IdempotencyKey) error
	// Get reads one: ErrNotFound.
	Get(ctx context.Context, subject, key string) (IdempotencyKey, error)
	// Prune deletes up to limit keys older than before and says how many.
	Prune(ctx context.Context, before time.Time, limit int) (int, error)
}

// The tables whose rows hold sealed values, as Rotation names them.
const (
	TableCredentials   = "credentials"
	TableFlows         = "flows"
	TableRegistrations = "registrations"
	TableConnectors    = "connectors"
)

// SealedTables lists them in the order a rotation walks them.
var SealedTables = []string{TableCredentials, TableFlows, TableRegistrations, TableConnectors}

// Rotation reads and rewrites the sealed values of every table by key.
type Rotation interface {
	// RewrapBatch rewraps the sealed values of up to limit rows of table
	// that are under a listed key other than the first, in one transaction
	// that locks its rows and skips rows another replica holds; n is how
	// many.
	RewrapBatch(ctx context.Context, table string, keys KeyIDs, limit int, rewrap func(Sealed) (Sealed, error)) (n int, err error)
	// CountNotFirst counts, per table, the sealed values not under the
	// first key.
	CountNotFirst(ctx context.Context, keys KeyIDs) (map[string]KeyCount, error)
}

// KeyIDs names the sealing keys.
type KeyIDs struct {
	First  []byte   // the id of the key that wraps
	Listed [][]byte // the id of every listed key, the first included
}

// KeyCount is what remains of a rotation in one table.
type KeyCount struct {
	NotFirst int64 // under a listed key other than the first: what a rewrap has left
	NoKey    int64 // under no listed key: what ponsd check fails on
}
