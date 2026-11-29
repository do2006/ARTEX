package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const engagementArtifactManifest = ".artex-engagement-artifacts.jsonl"

type engagementArtifactRecord struct {
	TaskID    int64     `json:"task_id"`
	Path      string    `json:"path"`
	SHA256    string    `json:"sha256"`
	Kind      string    `json:"kind"`
	Action    string    `json:"action"`
	Timestamp time.Time `json:"timestamp"`
	Detail    string    `json:"detail,omitempty"`
}

func (t *ToolSet) engagementArtifacts() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "engagement_artifacts",
		Description: "Manage temporary artifacts created by this ARTEX engagement inside the current run working directory. Actions: register (record an existing regular file and its SHA-256), list (show registered artifacts and latest audit events), cleanup (remove only a previously registered file when its current SHA-256 still matches the registered hash). Every action appends an audit event to .artex-engagement-artifacts.jsonl, which this tool never deletes. Paths must be relative to the working directory; traversal, symlinks, hard links, directories, and the manifest itself are refused. This supports accountable cleanup of engagement-created files; it does not erase independent logs or evidence.",
		Schema: obj(map[string]any{
			"action": str("required: register, list, or cleanup"),
			"path":   str("relative file path; required for register and cleanup"),
			"kind":   str("artifact category for register, e.g. canary, test-payload, temporary-output, credential-copy"),
			"detail": str("optional reason or engagement note"),
		}, "action"),
		ReadOnly: func(in json.RawMessage) bool {
			var a struct {
				Action string `json:"action"`
			}
			_ = json.Unmarshal(in, &a)
			return strings.EqualFold(a.Action, "list")
		},
		Concurrent:  func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(_ context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Action string `json:"action"`
				Path   string `json:"path"`
				Kind   string `json:"kind"`
				Detail string `json:"detail"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			a.Action = strings.ToLower(strings.TrimSpace(a.Action))
			if a.Action != "list" && a.Action != "register" && a.Action != "cleanup" {
				return actool.Errorf("action must be register, list, or cleanup"), nil
			}
			if strings.TrimSpace(t.workBase) == "" || tc == nil || strings.TrimSpace(tc.WorkingDir) == "" {
				return actool.Errorf("engagement_artifacts requires the run's configured data directory and working directory"), nil
			}
			var result actool.Result
			var operationErr error
			idErr := RunAsFileToolIdentity(func() {
				w, err := openWorkRoot(t.workBase, tc.WorkingDir)
				if err != nil {
					operationErr = err
					return
				}
				defer w.Close()
				result, operationErr = t.runEngagementArtifactAction(w, a.Action, a.Path, a.Kind, a.Detail)
			})
			if idErr != nil {
				return actool.Errorf("file-tool identity: " + idErr.Error()), nil
			}
			if operationErr != nil {
				return actool.Errorf("engagement artifact operation: " + operationErr.Error()), nil
			}
			return result, nil
		},
	})
}

func (t *ToolSet) runEngagementArtifactAction(w *workRoot, action, path, kind, detail string) (actool.Result, error) {
	if action == "list" {
		records, err := readEngagementArtifactRecords(w)
		if err != nil {
			return actool.Errorf("read artifact manifest: " + err.Error()), nil
		}
		return jsonResult(map[string]any{"task_id": t.taskID, "manifest": engagementArtifactManifest, "records": records})
	}
	rel, err := w.rel(path)
	if err != nil || rel == "." || filepath.ToSlash(rel) == engagementArtifactManifest {
		return actool.Errorf("path must name a file inside the run working directory and cannot be the audit manifest"), nil
	}
	if action == "register" {
		sha, err := hashRegularArtifact(w, rel)
		if err != nil {
			return actool.Errorf("register artifact: " + err.Error()), nil
		}
		rec := engagementArtifactRecord{TaskID: t.taskID, Path: filepath.ToSlash(rel), SHA256: sha, Kind: strings.TrimSpace(kind), Action: "registered", Timestamp: time.Now().UTC(), Detail: detail}
		if err := appendEngagementArtifactRecord(w, rec); err != nil {
			return actool.Errorf("write audit record: " + err.Error()), nil
		}
		return jsonResult(map[string]any{"registered": true, "path": rec.Path, "sha256": sha, "task_id": t.taskID})
	}
	records, err := readEngagementArtifactRecords(w)
	if err != nil {
		return actool.Errorf("read artifact manifest: " + err.Error()), nil
	}
	var registered *engagementArtifactRecord
	for i := range records {
		r := &records[i]
		if r.Path == filepath.ToSlash(rel) && r.Action == "registered" {
			registered = r
		}
		if r.Path == filepath.ToSlash(rel) && r.Action == "cleaned" {
			registered = nil
		}
	}
	if registered == nil {
		return actool.Errorf("cleanup refused: no active registration exists for this path"), nil
	}
	current, err := hashRegularArtifact(w, rel)
	if err != nil {
		return actool.Errorf("cleanup refused: " + err.Error()), nil
	}
	if current != registered.SHA256 {
		return actool.Errorf("cleanup refused: file contents changed since registration; preserve and review it rather than deleting an unverified file"), nil
	}
	if err := w.Remove(rel); err != nil {
		return actool.Errorf("remove registered artifact: " + err.Error()), nil
	}
	rec := engagementArtifactRecord{TaskID: t.taskID, Path: filepath.ToSlash(rel), SHA256: current, Kind: registered.Kind, Action: "cleaned", Timestamp: time.Now().UTC(), Detail: detail}
	if err := appendEngagementArtifactRecord(w, rec); err != nil {
		return actool.Errorf("artifact removed, but audit append failed: " + err.Error()), nil
	}
	return jsonResult(map[string]any{"cleaned": true, "path": rec.Path, "sha256": current, "audit_manifest_preserved": true})
}

func hashRegularArtifact(w *workRoot, rel string) (string, error) {
	fi, err := w.Lstat(rel)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errNotRegular
	}
	f, err := w.Open(rel)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := checkOpened(f); err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readEngagementArtifactRecords(w *workRoot) ([]engagementArtifactRecord, error) {
	f, err := w.Open(engagementArtifactManifest)
	if errors.Is(err, os.ErrNotExist) {
		return []engagementArtifactRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := checkOpened(f); err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	var out []engagementArtifactRecord
	for scanner.Scan() {
		var rec engagementArtifactRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			return nil, fmt.Errorf("invalid audit line: %w", err)
		}
		out = append(out, rec)
	}
	return out, scanner.Err()
}

func appendEngagementArtifactRecord(w *workRoot, rec engagementArtifactRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	fi, err := w.Lstat(engagementArtifactManifest)
	if err == nil && !fi.Mode().IsRegular() {
		return errNotRegular
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := w.OpenFile(engagementArtifactManifest, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o664)
	if err != nil {
		return err
	}
	if err := checkOpened(f); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
