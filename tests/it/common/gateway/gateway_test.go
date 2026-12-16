/*
 * Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
 *
 * Choreo Labs licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package gateway

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/wso2/api-platform/tests/framework/core/builder"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func writePolicy(t *testing.T, policiesDir, name string) {
	t.Helper()
	writeFile(t, filepath.Join(policiesDir, name, "policy-definition.yaml"), "name: "+name+"\nversion: v1.0.0\n")
	writeFile(t, filepath.Join(policiesDir, name, "it", "it-suite.yaml"), "suite: "+name+"\n")
}

func TestStageCopiesEachNamedPolicyExceptItsIntegrationTests(t *testing.T) {
	policies := t.TempDir()
	writePolicy(t, policies, "sample-policy")
	writePolicy(t, policies, "set-headers")
	writePolicy(t, policies, "unused")
	writeFile(t, filepath.Join(policies, "sample-policy", "internal", "logic.go"), "package internal\n")
	workspace := t.TempDir()

	// A policy named twice is staged once.
	tree, err := Stage(policies, workspace, "sample-policy", "set-headers", "sample-policy")
	require.NoError(t, err)

	require.Equal(t, filepath.Join(workspace, "policies"), tree)
	entries, err := os.ReadDir(tree)
	require.NoError(t, err)
	require.Len(t, entries, 2, "the staged tree holds only the named policies")
	require.FileExists(t, filepath.Join(tree, "sample-policy", "internal", "logic.go"))
	require.NoDirExists(t, filepath.Join(tree, "sample-policy", "it"))
	require.NoDirExists(t, filepath.Join(tree, "set-headers", "it"))
}

func TestStageKeepsAMajorVersionBesideV1(t *testing.T) {
	policies := t.TempDir()
	writePolicy(t, policies, "backend-jwt")
	writePolicy(t, policies, "backend-jwt/v2")
	writeFile(t, filepath.Join(policies, "backend-jwt", "v2", "logic.go"), "package v2\n")
	workspace := t.TempDir()

	tree, err := Stage(policies, workspace, "backend-jwt", "backend-jwt/v2")
	require.NoError(t, err)

	require.FileExists(t, filepath.Join(tree, "backend-jwt", "policy-definition.yaml"))
	require.NoDirExists(t, filepath.Join(tree, "backend-jwt", "v2"), "v1 does not carry the v2 source")
	require.FileExists(t, filepath.Join(tree, "backend-jwt-v2", "policy-definition.yaml"))
	require.FileExists(t, filepath.Join(tree, "backend-jwt-v2", "logic.go"))
	require.NoDirExists(t, filepath.Join(tree, "backend-jwt-v2", "it"))
}

func TestStageRejectsWhatIsNotAPolicyFolder(t *testing.T) {
	policies := t.TempDir()
	writeFile(t, filepath.Join(policies, "not-a-policy", "README.md"), "x\n")

	_, err := Stage(policies, t.TempDir(), "not-a-policy")
	require.ErrorContains(t, err, "not a policy folder")
}

func TestStageRefusesSymlinks(t *testing.T) {
	policies := t.TempDir()
	writePolicy(t, policies, "sample-policy")
	require.NoError(t, os.Symlink(filepath.Join(policies, "sample-policy", "policy-definition.yaml"),
		filepath.Join(policies, "sample-policy", "link.yaml")))

	_, err := Stage(policies, t.TempDir(), "sample-policy")
	require.ErrorContains(t, err, "symlink")
}

func TestPolicyNamesListsTheFoldersThatHoldAPolicyDefinition(t *testing.T) {
	policies := t.TempDir()
	writePolicy(t, policies, "b-policy")
	writePolicy(t, policies, "a-policy")
	writeFile(t, filepath.Join(policies, "docs", "README.md"), "x\n")
	writeFile(t, filepath.Join(policies, "stray-file"), "x\n")

	names, err := PolicyNames(policies)
	require.NoError(t, err)
	require.Equal(t, []string{"a-policy", "b-policy"}, names)
}

func TestPolicyNamesListsAMajorVersionFolderBesideV1(t *testing.T) {
	policies := t.TempDir()
	writePolicy(t, policies, "backend-jwt")
	writePolicy(t, policies, "backend-jwt/v2")
	writeFile(t, filepath.Join(policies, "cors", "v3", "notes.md"), "no definition here\n")
	writePolicy(t, policies, "cors")

	names, err := PolicyNames(policies)
	require.NoError(t, err)
	require.Equal(t, []string{"backend-jwt", "backend-jwt/v2", "cors"}, names)
}

func TestPrebuiltNeedsBothImages(t *testing.T) {
	t.Setenv(EnvController, "")
	t.Setenv(EnvRuntime, "")
	_, ok := Prebuilt()
	require.False(t, ok)

	t.Setenv(EnvController, "local/controller:1.2.0")
	_, ok = Prebuilt()
	require.False(t, ok)

	t.Setenv(EnvRuntime, "local/runtime:1.2.0")
	images, ok := Prebuilt()
	require.True(t, ok)
	require.Equal(t, Images{Controller: "local/controller:1.2.0", Runtime: "local/runtime:1.2.0"}, images)
}

func TestCheckVersionRequiresTheTagTheFrameworkWillBoot(t *testing.T) {
	images := Images{Controller: "registry:5000/controller:1.2.0", Runtime: "local/runtime:1.2.0"}

	require.NoError(t, images.CheckVersion("1.2.0"))
	require.ErrorContains(t, images.CheckVersion("1.1.0"), "is not tagged")
	require.ErrorContains(t, images.CheckVersion("latest"), "is not tagged")
	require.NoError(t, Images{Controller: "local/c:latest", Runtime: "local/r:latest"}.CheckVersion(" LATEST "))
	require.Error(t, Images{Controller: "local/c", Runtime: "local/r"}.CheckVersion("1.2.0"))
}

type recordingRunner struct{ commands []builder.Command }

func (r *recordingRunner) Run(_ context.Context, command builder.Command) error {
	r.commands = append(r.commands, command)
	return nil
}

func (r *recordingRunner) joined() []string {
	lines := make([]string, len(r.commands))
	for i, command := range r.commands {
		lines[i] = strings.Join(command.Args, " ")
	}
	return lines
}

func TestBuildBuildsOneImageSetAndTagsItWithTheVersion(t *testing.T) {
	policies := t.TempDir()
	for _, name := range []string{"a-policy", "b-policy"} {
		writePolicy(t, policies, name)
	}
	runner := &recordingRunner{}

	images, err := Build(context.Background(), BuildOptions{
		PoliciesDir: policies, Version: "1.1.0", Host: "docker.io/example/", Runner: runner,
	})
	require.NoError(t, err)

	require.Equal(t, Images{
		Controller: "local/apip-it-gateway-controller:1.1.0",
		Runtime:    "local/apip-it-gateway-runtime:1.1.0",
	}, images)
	lines := runner.joined()
	require.Contains(t, lines[0], "docker.io/example/gateway-builder:1.1.0")
	require.Contains(t, lines[0], "-gateway-controller-base-image docker.io/example/gateway-controller:1.1.0")
	require.Contains(t, lines[0], "-gateway-runtime-base-image docker.io/example/gateway-runtime:1.1.0")
	require.Len(t, lines, 5, "the builder run, two image builds and two tags")
	tagged := strings.Join(lines[len(lines)-2:], "\n")
	require.Contains(t, tagged, "local/apip-it-gateway-controller:1.1.0")
	require.Contains(t, tagged, "local/apip-it-gateway-runtime:1.1.0")
}

func TestBuildRequiresAVersionAndPolicies(t *testing.T) {
	policies := t.TempDir()
	_, err := Build(context.Background(), BuildOptions{PoliciesDir: policies, Runner: &recordingRunner{}})
	require.ErrorContains(t, err, "version")

	_, err = Build(context.Background(), BuildOptions{PoliciesDir: policies, Version: "1.2.0", Runner: &recordingRunner{}})
	require.ErrorIs(t, err, errNoPolicies)
}

func TestPolicyOfTellsAVersionFolderFromATopLevelPolicyNamedLikeOne(t *testing.T) {
	root := filepath.Join("repo", "policies")

	dir, name := PolicyOf(filepath.Join(root, "backend-jwt"))
	require.Equal(t, root, dir)
	require.Equal(t, "backend-jwt", name)

	dir, name = PolicyOf(filepath.Join(root, "backend-jwt", "v2"))
	require.Equal(t, root, dir)
	require.Equal(t, "backend-jwt/v2", name)

	// A top-level policy that happens to be named v2 sits directly in policies, so it is a policy.
	dir, name = PolicyOf(filepath.Join(root, "v2"))
	require.Equal(t, root, dir)
	require.Equal(t, "v2", name)
}

func TestPolicyNamesSkipsAFolderItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permissions do not stop root")
	}
	policies := t.TempDir()
	writePolicy(t, policies, "readable")
	locked := filepath.Join(policies, "locked")
	require.NoError(t, os.MkdirAll(locked, 0o755))
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	names, err := PolicyNames(policies)
	require.NoError(t, err)
	require.Equal(t, []string{"readable"}, names)
}

func TestCopyTreeKeepsAVersionFolderOutsideAPolicyTree(t *testing.T) {
	source := t.TempDir()
	writeFile(t, filepath.Join(source, "v2", "policy-definition.yaml"), "name: x\nversion: v2.0.0\n")
	destination := t.TempDir()

	require.NoError(t, CopyTree(source, destination))

	require.FileExists(t, filepath.Join(destination, "v2", "policy-definition.yaml"), "an overlay tree is copied whole")
}

func stagePoliciesForBuild(t *testing.T) string {
	t.Helper()
	policies := t.TempDir()
	writePolicy(t, policies, "a-policy")
	return policies
}

func TestCoverageBuildInstrumentsThePolicyEngineOnLatestOnly(t *testing.T) {
	policies := stagePoliciesForBuild(t)
	runner := &writingRunner{t: t}
	_, err := Build(context.Background(), BuildOptions{PoliciesDir: policies, Version: "latest", Runner: runner, Coverage: true})
	require.NoError(t, err)

	var builderRuns, others int
	for _, command := range runner.commands {
		joined := strings.Join(command.Args, " ")
		if len(command.Args) > 1 && command.Args[1] == "run" {
			builderRuns++
			require.Contains(t, joined, "-e COVERAGE=true")
			require.Contains(t, joined, "-e COVERPKG="+CoveragePackages)
			continue
		}
		others++
		require.NotContains(t, joined, "COVERAGE=true", "only the builder run is instrumented: %s", joined)
	}
	require.Equal(t, 1, builderRuns)
	require.Positive(t, others)

	_, err = Build(context.Background(), BuildOptions{PoliciesDir: policies, Version: "1.2.0", Runner: &recordingRunner{}, Coverage: true})
	require.ErrorContains(t, err, "coverage needs gateway version latest")
}

func TestBuildWithoutCoverageLeavesTheBuilderRunAlone(t *testing.T) {
	policies := stagePoliciesForBuild(t)
	runner := &recordingRunner{}
	_, err := Build(context.Background(), BuildOptions{PoliciesDir: policies, Version: "latest", Runner: runner})
	require.NoError(t, err)
	for _, command := range runner.commands {
		require.NotContains(t, strings.Join(command.Args, " "), "COVERAGE")
	}
}

// writingRunner records the commands like recordingRunner and, like the gateway-builder, writes
// the Dockerfile of the runtime image into the workspace it is given.
type writingRunner struct {
	recordingRunner
	t *testing.T

	// keep makes it read the Dockerfile the runtime image build is given, before the build ends.
	keep        bool
	dockerfiles string
	patchedPath string
}

func (r *writingRunner) Run(ctx context.Context, command builder.Command) error {
	if len(command.Args) > 1 && command.Args[1] == "run" {
		for i, arg := range command.Args {
			if arg == "-v" && i+1 < len(command.Args) {
				workspace, _, _ := strings.Cut(command.Args[i+1], ":")
				writeFile(r.t, filepath.Join(workspace, "output", "gateway-runtime", "Dockerfile"), "FROM runtime\n")
			}
		}
	}
	if r.keep && len(command.Args) > 1 && command.Args[1] == "buildx" {
		if i := slices.Index(command.Args, "-f"); i >= 0 && strings.Contains(strings.Join(command.Args, " "), "gateway-runtime") {
			if content, err := os.ReadFile(command.Args[i+1]); err == nil {
				r.dockerfiles = string(content)
				r.patchedPath = command.Args[i+1]
			}
		}
	}
	return r.recordingRunner.Run(ctx, command)
}

func TestCoverageBuildGivesTheRuntimeImageADockerfileWithTheVolumeAndLeavesTheOriginalAlone(t *testing.T) {
	policies := stagePoliciesForBuild(t)
	runner := &writingRunner{t: t, keep: true}
	_, err := Build(context.Background(), BuildOptions{PoliciesDir: policies, Version: "latest", Runner: runner, Coverage: true})
	require.NoError(t, err)

	var original string
	for _, command := range runner.commands {
		if i := slices.Index(command.Args, "-f"); i >= 0 && command.Args[1] == "buildx" && strings.Contains(strings.Join(command.Args, " "), "gateway-runtime") {
			original = command.Args[i+1]
		}
	}
	require.NotEmpty(t, original, "the runtime image build names its Dockerfile")
	require.Contains(t, runner.dockerfiles, "VOLUME /coverage", "the build was given a Dockerfile that declares the volume")
	require.NotContains(t, runner.dockerfiles, "FROM runtime\nVOLUME", "the volume line follows the original content")
	require.True(t, strings.HasPrefix(runner.dockerfiles, "FROM runtime\n"))
	require.NotEqual(t, "", runner.patchedPath)
	require.NoFileExists(t, runner.patchedPath, "the copy is removed after the build")
}

func TestDockerfileWithCoverageVolumeCopiesAndLeavesTheOriginalAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway-runtime", "Dockerfile")
	writeFile(t, path, "FROM runtime\nENTRYPOINT [\"/entry\"]\n")
	// The gateway-builder writes as root: the original must not need to be writable.
	require.NoError(t, os.Chmod(path, 0o444))

	patched, err := dockerfileWithCoverageVolume(path)
	require.NoError(t, err)
	defer os.RemoveAll(filepath.Dir(patched))

	content, err := os.ReadFile(patched)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(content), "FROM runtime\nENTRYPOINT"))
	require.True(t, strings.HasSuffix(string(content), "VOLUME /coverage\n"))
	require.Contains(t, string(content), "coverage=="+pythonCoverageVersion, "the Python policies are measured too")
	require.Contains(t, string(content), `ENV PYTHONPATH="/app/python-coverage:${PYTHONPATH}"`)
	require.Less(t, strings.Index(string(content), "pip3 install"), strings.Index(string(content), "VOLUME /coverage"),
		"the volume follows the steps that build the image")
	original, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "FROM runtime\nENTRYPOINT [\"/entry\"]\n", string(original))

	_, err = dockerfileWithCoverageVolume(path + ".missing")
	require.ErrorContains(t, err, "declaring the coverage volume")
}

func TestOnlyTheRuntimeImageBuildIsRecognised(t *testing.T) {
	require.True(t, isRuntimeDockerfile("/tmp/ws/output/gateway-runtime/Dockerfile"))
	require.False(t, isRuntimeDockerfile("/tmp/ws/output/gateway-controller/Dockerfile"))
}

func TestCollectCoverageReadsTheEnvironment(t *testing.T) {
	t.Setenv(EnvCollectCoverage, "")
	require.False(t, CollectCoverage())
	t.Setenv(EnvCollectCoverage, "1")
	require.True(t, CollectCoverage())
	t.Setenv(EnvCollectCoverage, "true")
	require.True(t, CollectCoverage())
}

func TestPythonCoverageLinesWriteTheEmbeddedSiteCustomize(t *testing.T) {
	lines := pythonCoverageLines()
	encoded := base64.StdEncoding.EncodeToString(pythonSiteCustomize)
	require.Contains(t, lines, "echo "+encoded+" | base64 -d > /app/python-coverage/sitecustomize.py")
	require.Contains(t, string(pythonSiteCustomize), `SOURCE = "/app/python-executor/policies"`)
	require.Contains(t, string(pythonSiteCustomize), `OUT = "/coverage/python"`)
	require.Contains(t, lines, "python3 -S /app/python-coverage/sitecustomize.py --baseline", "the image carries every Python statement, as the Go counters do")
	require.Contains(t, lines, "chown -R wso2 /coverage/python", "the executor, running as wso2, writes its reports beside the baseline")
	require.True(t, strings.HasSuffix(strings.TrimSpace(lines), "USER wso2"), "the image runs as the gateway user again")
}
