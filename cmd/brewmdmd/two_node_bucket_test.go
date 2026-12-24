//go:build two_node_proof

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/testcontainers/testcontainers-go"
)

// twoNodeBucketImage is a small S3-compatible server that keeps its objects in
// a directory. It is a test dependency only.
const twoNodeBucketImage = "docker.io/versity/versitygw:v1.12.0@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158"

const (
	twoNodeBucketPath = "/api/v1/settings/package-storage"
	twoNodeMoved      = "6.0.0" // the release stored before the move
)

type twoNodeBucket struct {
	fixture    *twoNodeFixture
	client     *s3.Client
	connection packagebucket.Connection
	revision   int64
	before     twoNodeJourney
}

// startBucketServer runs the server on the loopback interface the nodes share,
// with credentials made for this run.
func (fixture *twoNodeFixture) startBucketServer(ctx context.Context, t *testing.T) *twoNodeBucket {
	t.Helper()
	address := twoNodeAddress(t)
	bucket := &twoNodeBucket{fixture: fixture, connection: packagebucket.Connection{
		Endpoint: "http://" + address, Region: "us-east-1", Bucket: "brewmdm-packages", Prefix: "two-nodes",
		AccessKeyID: "two-node-fixture", SecretAccessKey: uuid.NewString(),
	}}
	name := "two-node-bucket-" + uuid.NewString()
	t.Cleanup(func() {
		step, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if t.Failed() {
			output, _ := exec.CommandContext(step, "docker", "logs", "--tail", "100", name).CombinedOutput() // #nosec G204 -- this test's own container.
			t.Logf("bucket server, synthetic data only:\n%s", output)
		}
		if _, err := twoNodeDocker(step, nil, nil, "rm", "--force", "--volumes", name); err != nil {
			t.Errorf("remove the bucket server: %v", err)
		}
	})
	if _, err := twoNodeDocker(ctx, nil, []string{"ROOT_ACCESS_KEY=" + bucket.connection.AccessKeyID, "ROOT_SECRET_KEY=" + bucket.connection.SecretAccessKey},
		"run", "--detach", "--name", name, "--network", fixture.namespace, "--label", twoNodeSessionLabel+"="+testcontainers.SessionID(),
		"--volume", "/tmp/vgw", "--env", "ROOT_ACCESS_KEY", "--env", "ROOT_SECRET_KEY",
		twoNodeBucketImage, "--port", address, "posix", "/tmp/vgw"); err != nil {
		t.Fatal(err)
	}
	bucket.client = s3.New(s3.Options{
		BaseEndpoint: aws.String(bucket.connection.Endpoint), Region: bucket.connection.Region, UsePathStyle: true,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: bucket.connection.AccessKeyID, SecretAccessKey: bucket.connection.SecretAccessKey}, nil
		}),
	})
	starting, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var last error
	if err := twoNodeAwait(starting, func() (bool, error) {
		_, last = bucket.client.CreateBucket(starting, &s3.CreateBucketInput{Bucket: &bucket.connection.Bucket})
		return last == nil, nil
	}); err != nil {
		t.Fatalf("the bucket server did not become ready: %v: %v", err, last)
	}
	return bucket
}

// moveToBucket follows the documented move for a deployment of one node: store
// a package in the directory, save the bucket in Settings, copy, and stop. The
// caller then starts both nodes, which open the bucket.
func (fixture *twoNodeFixture) moveToBucket(ctx context.Context, t *testing.T, volumes []string, address string) *twoNodeBucket {
	t.Helper()
	bucket := fixture.startBucketServer(ctx, t)
	node := fixture.startNode(ctx, t, volumes, address, 0)
	var err error
	if bucket.before, err = fixture.journey(ctx, nil); err != nil {
		t.Fatalf("one node on its directory: %v", err)
	}
	if err := fixture.transferPackage(ctx, bucket.before, twoNodeMoved, 0, 0); err != nil {
		t.Fatalf("package through the directory: %v", err)
	}
	if objects := bucket.objects(ctx, t); len(objects) != 0 {
		t.Fatalf("the bucket holds %v before it is chosen", objects)
	}
	view := bucket.save(ctx, t, bucket.before.owner, bucket.connection.Bucket)
	if view.Location != "bucket" || !view.RestartPending {
		t.Fatalf("the saved bucket reads as %+v, want a change that waits for a restart", view)
	}

	copied := map[string]packagebucket.CopyResult{}
	output, err := twoNodeDocker(ctx, nil, nil, "exec", node.container, "/usr/local/bin/brewmdmd", copyPackagesCommand)
	if err != nil {
		t.Fatalf("copy the packages: %v", err)
	}
	for line := range strings.Lines(output) {
		var result copiedPackages
		if json.Unmarshal([]byte(line), &result) == nil && result.Store != "" {
			copied[result.Store] = result.CopyResult
		}
	}
	updates, checked := copied["endpoint-update-packages"]
	if _, catalogue := copied["package-catalogue"]; !checked || !catalogue || updates.Copied != 1 || updates.Present != 0 || len(updates.Damaged) != 0 {
		t.Fatalf("the copy reported %+v, want the one stored package", copied)
	}
	if _, err := twoNodeDocker(ctx, nil, nil, "stop", "--time", "40", node.container); err != nil {
		t.Fatal(err)
	}
	return bucket
}

// requireMoved downloads the package stored before the move through node 1,
// whose directories were created empty and are its own.
func (bucket *twoNodeBucket) requireMoved(ctx context.Context, t *testing.T) {
	t.Helper()
	if err := bucket.fixture.downloadPackage(ctx, bucket.before.agent, twoNodeMoved, 1); err != nil {
		t.Fatalf("the moved package through a node that never had it: %v", err)
	}
	t.Log("evidence: a package copied from node 0's directory to the bucket downloaded whole through node 1, which shares no directory with it")
}

// requireOneObject publishes a stored release again through a node and finds
// every object as it was.
func (bucket *twoNodeBucket) requireOneObject(ctx context.Context, t *testing.T, journey twoNodeJourney, version string, node int) {
	t.Helper()
	before := bucket.objects(ctx, t)
	// Two identities and three packages.
	if len(before) != 5 {
		t.Fatalf("the bucket holds %d objects, want 5: %v", len(before), before)
	}
	var manifest string
	if err := bucket.fixture.database.QueryRow(ctx, `SELECT manifest_id::text FROM endpoint_update_release_manifests m
 JOIN endpoint_update_releases r ON r.id=m.release_id WHERE r.release_version=$1`, version).Scan(&manifest); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // An object's time has whole seconds.
	if _, err := journey.owner.call(ctx, strconv.Itoa(node), http.MethodPut, "/api/v1/endpoint-update/packages/"+manifest, "application/octet-stream", twoNodePackage(version), http.StatusNoContent); err != nil {
		t.Fatalf("publish a stored package again: %v", err)
	}
	after := bucket.objects(ctx, t)
	for name, object := range before {
		if after[name] != object {
			t.Fatalf("object %s changed from %q to %q", name, object, after[name])
		}
	}
	if len(after) != len(before) {
		t.Fatalf("a second publisher left %d objects, want %d", len(after), len(before))
	}
	t.Logf("evidence: node %d published a package that was already stored, and the bucket's object did not change", node)
}

// requireOtherBucketRefused starts a third node while the setting names another
// bucket. It must stop with the storage refusal and name the setting. A serving
// node writes nothing to its container's log, so both are read from the
// telemetry it exports before it exits. The setting is then put back.
func (bucket *twoNodeBucket) requireOtherBucketRefused(ctx context.Context, t *testing.T, owner twoNodeOwner) {
	t.Helper()
	other := "another-bucket"
	if _, err := bucket.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &other}); err != nil {
		t.Fatal(err)
	}
	bucket.save(ctx, t, owner, other)
	serving, err := bucket.fixture.nodeIDs(ctx)
	if err != nil || len(serving) != 2 {
		t.Fatalf("read the serving nodes: %v: %v", serving, err)
	}
	if early, _ := bucket.fixture.telemetry.refusedStorage(); early != "" {
		t.Fatalf("node %s recorded a storage refusal before the third node started", early)
	}
	stray := bucket.fixture.launch(ctx, t, twoNodeVolumes(ctx, t), twoNodeAddress(t), 2)
	waiting, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	status, err := twoNodeDocker(waiting, nil, nil, "wait", stray.container)
	if err != nil {
		t.Fatalf("a node on another bucket kept running: %v", err)
	}
	refused, records := bucket.fixture.telemetry.refusedStorage()
	if status != "1" || refused == "" {
		t.Fatalf("a node on another bucket exited with status %s without the storage refusal", status)
	}
	if slices.ContainsFunc(serving, func(id uuid.UUID) bool { return id.String() == refused }) {
		t.Fatalf("serving node %s recorded the storage refusal", refused)
	}
	if !slices.ContainsFunc(records, func(record twoNodeLogRecord) bool {
		return strings.Contains(record.message, "Settings > Features > Package storage")
	}) {
		t.Fatalf("the refused node did not name the setting to correct: %+v", records)
	}
	bucket.save(ctx, t, owner, bucket.connection.Bucket)
	t.Logf("evidence: a third node on another bucket was refused at start with %s, and named the setting", obs.CausePackageStorageNotShared)
}

func (bucket *twoNodeBucket) save(ctx context.Context, t *testing.T, owner twoNodeOwner, name string) runtimesettings.PackageStorageView {
	t.Helper()
	// The in-place step-up has its own tests; here the session is made recent.
	if _, err := bucket.fixture.database.Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE revoked_at IS NULL`); err != nil {
		t.Fatal(err)
	}
	connection := bucket.connection
	connection.Bucket = name
	body, err := json.Marshal(map[string]any{"expectedRevision": bucket.revision, "connection": connection})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := owner.call(ctx, "", http.MethodPut, twoNodeBucketPath, "application/json", body, http.StatusOK)
	if err != nil {
		t.Fatalf("save the bucket in Settings: %v", err)
	}
	if strings.Contains(string(answer), connection.SecretAccessKey) {
		t.Fatal("the answer carries the secret key")
	}
	var view runtimesettings.PackageStorageView
	if err := json.Unmarshal(answer, &view); err != nil {
		t.Fatal(err)
	}
	bucket.revision = view.Revision
	return view
}

// objects maps each stored object to its tag and time.
func (bucket *twoNodeBucket) objects(ctx context.Context, t *testing.T) map[string]string {
	t.Helper()
	listed, err := bucket.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &bucket.connection.Bucket})
	if err != nil {
		t.Fatalf("list the bucket: %v", err)
	}
	found := map[string]string{}
	for _, object := range listed.Contents {
		if strings.HasSuffix(aws.ToString(object.Key), "/") {
			continue // A directory the server made for a prefix.
		}
		found[aws.ToString(object.Key)] = fmt.Sprintf("%s %s", aws.ToString(object.ETag), aws.ToTime(object.LastModified).UTC().Format(time.RFC3339Nano))
	}
	return found
}
