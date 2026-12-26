package postgres_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	store "github.com/faustbrian/go-authorization/v5/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Erasure deletes the subject's epoch in every namespace of its tenant only,
// leaves other subjects and tenants, and fails closed afterwards: reads deny
// and advances conflict. A rolled-back erasure leaves everything in place.
func TestIntegrationEraseSubjectAuthorities(t *testing.T) {
	url := os.Getenv("POSTGRES_URL")
	if url == "" {
		t.Skip("POSTGRES_URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "authorization_authority_erase_test"
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err = pool.Exec(ctx, "CREATE SCHEMA authorization_authority_erase_test"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if _, err := pool.Exec(cleanup, "DROP SCHEMA authorization_authority_erase_test CASCADE"); err != nil {
			t.Error("owned test schema cleanup failed", err)
		}
	}()
	if _, err = pool.Exec(ctx, store.SchemaMigration().Up); err != nil {
		t.Fatal(err)
	}
	migration, err := store.AuthoritySchemaMigration(2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, migration.Up); err != nil {
		t.Fatal(err)
	}
	index, err := store.AuthoritySubjectIndexMigration(3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, index.Up); err != nil {
		t.Fatal("build the subject index concurrently", err)
	}
	// The erasure reaches the subject through the index, not a tenant scan.
	if _, err = pool.Exec(ctx, `INSERT INTO authorization_subject_authorities(tenant_id,policy_namespace,subject_id,version)
 SELECT 'tenant','namespace-'||n,'filler-'||n,1 FROM generate_series(1,2000) n; ANALYZE authorization_subject_authorities`); err != nil {
		t.Fatal(err)
	}
	var plan string
	rows, err := pool.Query(ctx, `EXPLAIN (FORMAT TEXT) DELETE FROM authorization_subject_authorities WHERE tenant_id='tenant' AND subject_id='subject' RETURNING policy_namespace`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan += line + "\n"
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan, "authorization_subject_authorities_subject") {
		t.Fatal("erasure does not use the subject index", plan)
	}
	if _, err = pool.Exec(ctx, `DELETE FROM authorization_subject_authorities WHERE subject_id LIKE 'filler-%'`); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO authorization_subject_authorities(tenant_id,policy_namespace,subject_id,version) VALUES
 ('tenant','identity-self','subject',7),('tenant','users','subject',3),('tenant','identity-self','other',2),('other','identity-self','subject',5)`); err != nil {
		t.Fatal(err)
	}
	remaining := func() int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM authorization_subject_authorities`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	erase := func(commit bool) int {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackAuthorityFixture(tx)
		n, err := store.EraseSubjectAuthorities(ctx, tx, "tenant", "subject", time.Second)
		if err != nil {
			t.Fatal("erase the subject's authorities", err)
		}
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		return n
	}
	if n := erase(false); n != 2 || remaining() != 4 {
		t.Fatal("a rolled-back erasure changed authority", n)
	}
	if n := erase(true); n != 2 || remaining() != 2 {
		t.Fatal("erasure did not delete exactly the subject's two namespaces", n)
	}
	if n := erase(true); n != 0 || remaining() != 2 {
		t.Fatal("erasing an absent subject was not a no-op", n)
	}
	owner, err := store.NewAuthorityStore(pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	erased := store.AuthorityScope{TenantID: "tenant", PolicyNamespace: "identity-self", SubjectID: "subject"}
	if _, err := owner.Get(ctx, erased); !errors.Is(err, store.ErrAuthorityDenied) {
		t.Fatal("an erased authority was readable", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackAuthorityFixture(tx)
	if _, err := store.AdvanceAuthority(ctx, tx, erased, 7, time.Second); !errors.Is(err, store.ErrAuthorityConflict) {
		t.Fatal("an erased authority advanced", err)
	}
	if err := store.RequireAuthority(ctx, tx, erased, 7, time.Second); !errors.Is(err, store.ErrAuthorityDenied) {
		t.Fatal("an erased authority was required", err)
	}
	for _, kept := range []store.AuthorityScope{{TenantID: "tenant", PolicyNamespace: "identity-self", SubjectID: "other"}, {TenantID: "other", PolicyNamespace: "identity-self", SubjectID: "subject"}} {
		if _, err := owner.Get(ctx, kept); err != nil {
			t.Fatal("erasure reached another subject or tenant", err)
		}
	}
}
