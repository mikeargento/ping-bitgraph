//go:build !dblvtest

package result

// TestBuild is false in every build but one made with the dblvtest tag, which also trusts a stand-in GPU's root.
const TestBuild = false
