package server

import (
	"bufio"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A move shows from its first step, while the service still runs where it was (ADR 0090): it is the
// deployment on its way beside the live one.
func TestMoveIsOnItsWay(t *testing.T) {
	store := newTestStore(t)
	ctx := t.Context()
	_, workspace, _ := store.CreateOwner(ctx, "owner@example.com", "Owner", "unused-password-hash")
	project, env, _ := store.CreateProject(ctx, workspace.ID, "Moves", "")
	svc, _ := store.CreateService(ctx, NewService{ProjectID: project.ID, Name: "redis", Kind: "database", Template: "redis"})
	from, _ := store.CreateNode(ctx, "a", []byte("a-token-hash"), true)
	to, _ := store.CreateNode(ctx, "b", []byte("b-token-hash"), true)
	live := Deployment{ServiceID: svc.ID, EnvironmentID: env.ID, Trigger: "manual", NodeID: &from.ID}
	if err := store.CreateDeployment(ctx, &live); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeploymentStatus(ctx, live.ID, StatusActive, ""); err != nil {
		t.Fatal(err)
	}
	move := Deployment{ServiceID: svc.ID, EnvironmentID: env.ID, Trigger: "move", NodeID: &to.ID, Status: StatusMoving}
	if err := store.CreateDeployment(ctx, &move); err != nil {
		t.Fatal(err)
	}
	latest, err := store.LatestDeployments(ctx, env.ID)
	if err != nil || len(latest) != 1 || latest[0].ID != live.ID {
		t.Fatalf("shown as running: %+v, %v; want the live deployment", latest, err)
	}
	inflight, err := store.InFlightDeployments(ctx, env.ID)
	if err != nil || inflight[svc.ID].ID != move.ID {
		t.Fatalf("on its way: %+v, %v; want the move", inflight, err)
	}
}

// The log of a move stays open while it copies the service's data: what follows is the deployment itself.
func TestTheLogOfAMoveStaysOpen(t *testing.T) {
	store := newTestStore(t)
	ctx := t.Context()
	owner, workspace, _ := store.CreateOwner(ctx, "owner@example.com", "Owner", "unused-password-hash")
	project, env, _ := store.CreateProject(ctx, workspace.ID, "Moves", "")
	svc, _ := store.CreateService(ctx, NewService{ProjectID: project.ID, Name: "redis", Kind: "database", Template: "redis"})
	node, _ := store.CreateNode(ctx, "b", []byte("b-token-hash"), true)
	move := Deployment{ServiceID: svc.ID, EnvironmentID: env.ID, Trigger: "move", NodeID: &node.ID, Status: StatusMoving}
	if err := store.CreateDeployment(ctx, &move); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, hashToken("move-log-session"), owner.ID, time.Now().Add(time.Hour), "test", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	s := &Server{store: store, log: slog.New(slog.DiscardHandler), loginLimiter: newLimiter(100, time.Minute), accountLimiter: newLimiter(100, time.Minute), cfg: Config{PanelDomain: "servera.test"}}
	ts := httptest.NewServer(s.routes())
	defer ts.Close()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/deployments/"+move.ID.String()+"/logs", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: "move-log-session"})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("answered %d", res.StatusCode)
	}
	told, ended := 0, false
	for in := bufio.NewScanner(res.Body); !ended && in.Scan(); {
		switch in.Text() {
		case "event: deployment":
			// It was told once more while it moved: now it is over.
			if told++; told == 2 {
				if err := store.SetDeploymentStatus(ctx, move.ID, StatusActive, ""); err != nil {
					t.Fatal(err)
				}
			}
		case "event: end":
			ended = true
		}
	}
	if told < 3 || !ended {
		t.Errorf("told %d times, ended: %v; want it to go on until the move is over, and to end then", told, ended)
	}
}
