package admissionpolicy

import (
	"testing"

	engineapi "github.com/kyverno/kyverno/pkg/engine/api"
	kubeutils "github.com/kyverno/kyverno/pkg/utils/kube"
	"gotest.tools/v3/assert"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func vapBinding(name string, actions ...admissionregistrationv1.ValidationAction) admissionregistrationv1.ValidatingAdmissionPolicyBinding {
	return admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        "multi-binding-policy",
			ValidationActions: actions,
		},
	}
}

func podResourceAndGVR(t *testing.T) (unstructured.Unstructured, schema.GroupVersionResource) {
	t.Helper()
	resource, err := kubeutils.BytesToUnstructured([]byte(`{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "test-pod", "namespace": "default"},
		"spec": {"containers": [{"name": "nginx", "image": "nginx:latest"}]}
	}`))
	assert.NilError(t, err)
	return *resource, schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}
}

// TestValidate_MultipleBindings_DenyNotOverwrittenByPass reproduces the ordering bug: with two
// bindings on one VAP, the last binding's engine response used to replace the previous one, so a
// deny conclusion was overwritten by pass and the result flipped when the binding order changed.
func TestValidate_MultipleBindings_DenyNotOverwrittenByPass(t *testing.T) {
	resource, gvr := podResourceAndGVR(t)
	policy := &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "multi-binding-policy"},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			Validations: []admissionregistrationv1.Validation{{
				Expression: `object.metadata.name == "must-not-exist"`,
			}},
		},
	}
	denyBinding := vapBinding("deny-binding", admissionregistrationv1.Deny)
	auditBinding := vapBinding("audit-binding", admissionregistrationv1.Audit)

	for _, tc := range []struct {
		name     string
		bindings []admissionregistrationv1.ValidatingAdmissionPolicyBinding
	}{
		{name: "deny first", bindings: []admissionregistrationv1.ValidatingAdmissionPolicyBinding{denyBinding, auditBinding}},
		{name: "deny last", bindings: []admissionregistrationv1.ValidatingAdmissionPolicyBinding{auditBinding, denyBinding}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policyData := engineapi.NewValidatingAdmissionPolicyData(policy, tc.bindings...)
			resp, err := Validate(policyData, resource, resource.GroupVersionKind(), gvr, map[string]map[string]string{}, nil, &authenticationv1.UserInfo{}, true)
			assert.NilError(t, err)
			assert.Equal(t, 2, len(resp.PolicyResponse.Rules), "each matched binding must keep its own entry")
			assert.Equal(t, engineapi.RuleStatusFail, resp.PolicyResponse.Rules[0].Status(), "deny must be reported first regardless of binding order")
			assert.Equal(t, "deny-binding", resp.PolicyResponse.Rules[0].ValidatingAdmissionPolicyBinding().Name)
			assert.Equal(t, engineapi.RuleStatusWarn, resp.PolicyResponse.Rules[1].Status(), "audit-only binding must not become a hard fail")
			assert.Equal(t, "audit-binding", resp.PolicyResponse.Rules[1].ValidatingAdmissionPolicyBinding().Name)
			assert.Equal(t, "true", resp.PolicyResponse.Rules[1].Properties()[vapAuditAnnotationProperty])
		})
	}
}

// TestValidate_MultipleBindings_PassKeptWhenAllPass ensures merging does not invent failures when
// every binding admits the resource.
func TestValidate_MultipleBindings_PassKeptWhenAllPass(t *testing.T) {
	resource, gvr := podResourceAndGVR(t)
	policy := &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "multi-binding-policy"},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			Validations: []admissionregistrationv1.Validation{{Expression: "true"}},
		},
	}
	policyData := engineapi.NewValidatingAdmissionPolicyData(policy,
		vapBinding("audit-binding", admissionregistrationv1.Audit),
		vapBinding("warn-binding", admissionregistrationv1.Warn),
	)
	resp, err := Validate(policyData, resource, resource.GroupVersionKind(), gvr, map[string]map[string]string{}, nil, &authenticationv1.UserInfo{}, true)
	assert.NilError(t, err)
	assert.Equal(t, 2, len(resp.PolicyResponse.Rules))
	for _, rule := range resp.PolicyResponse.Rules {
		assert.Equal(t, engineapi.RuleStatusPass, rule.Status())
	}
}

// TestValidate_EvalError_FailurePolicyRouting checks that EvalError honors the VAP FailurePolicy
// instead of unconditionally failing: Fail denies through the binding actions, Ignore admits the
// resource without claiming the evaluation passed.
func TestValidate_EvalError_FailurePolicyRouting(t *testing.T) {
	resource, gvr := podResourceAndGVR(t)
	// object.foo.bar does not exist on a Pod, so the expression errors at runtime.
	brokenValidation := admissionregistrationv1.Validation{Expression: "object.foo.bar == 1"}

	t.Run("fail policy with deny binding", func(t *testing.T) {
		failPolicy := admissionregistrationv1.Fail
		policy := &admissionregistrationv1.ValidatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "eval-error-fail"},
			Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
				FailurePolicy: &failPolicy,
				Validations:   []admissionregistrationv1.Validation{brokenValidation},
			},
		}
		policyData := engineapi.NewValidatingAdmissionPolicyData(policy, vapBinding("deny-binding", admissionregistrationv1.Deny))
		resp, err := Validate(policyData, resource, resource.GroupVersionKind(), gvr, map[string]map[string]string{}, nil, &authenticationv1.UserInfo{}, true)
		assert.NilError(t, err)
		assert.Equal(t, 1, len(resp.PolicyResponse.Rules))
		assert.Equal(t, engineapi.RuleStatusError, resp.PolicyResponse.Rules[0].Status())
	})

	t.Run("fail policy with audit-only binding", func(t *testing.T) {
		failPolicy := admissionregistrationv1.Fail
		policy := &admissionregistrationv1.ValidatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "eval-error-fail-audit"},
			Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
				FailurePolicy: &failPolicy,
				Validations:   []admissionregistrationv1.Validation{brokenValidation},
			},
		}
		policyData := engineapi.NewValidatingAdmissionPolicyData(policy, vapBinding("audit-binding", admissionregistrationv1.Audit))
		resp, err := Validate(policyData, resource, resource.GroupVersionKind(), gvr, map[string]map[string]string{}, nil, &authenticationv1.UserInfo{}, true)
		assert.NilError(t, err)
		assert.Equal(t, 1, len(resp.PolicyResponse.Rules))
		assert.Equal(t, engineapi.RuleStatusWarn, resp.PolicyResponse.Rules[0].Status(), "audit-only binding must not block on evaluation error")
		assert.Equal(t, "Audit", resp.PolicyResponse.Rules[0].Properties()[vapValidationActionsProperty])
	})

	t.Run("ignore policy admits without pass", func(t *testing.T) {
		ignorePolicy := admissionregistrationv1.Ignore
		policy := &admissionregistrationv1.ValidatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "eval-error-ignore"},
			Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
				FailurePolicy: &ignorePolicy,
				Validations:   []admissionregistrationv1.Validation{brokenValidation},
			},
		}
		policyData := engineapi.NewValidatingAdmissionPolicyData(policy, vapBinding("deny-binding", admissionregistrationv1.Deny))
		resp, err := Validate(policyData, resource, resource.GroupVersionKind(), gvr, map[string]map[string]string{}, nil, &authenticationv1.UserInfo{}, true)
		assert.NilError(t, err)
		assert.Equal(t, 1, len(resp.PolicyResponse.Rules))
		assert.Equal(t, engineapi.RuleStatusSkip, resp.PolicyResponse.Rules[0].Status(), "ignored evaluation errors must not be reported as compliance")
		assert.Assert(t, resp.PolicyResponse.Rules[0].Message() != "")
	})
}

// TestValidate_WarnActionBecomesWarning checks that a Warn-only binding surfaces as a warning
// rule response rather than a pass or fail.
func TestValidate_WarnActionBecomesWarning(t *testing.T) {
	resource, gvr := podResourceAndGVR(t)
	policy := &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "warn-policy"},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			Validations: []admissionregistrationv1.Validation{{
				Expression: `object.metadata.name == "other-pod"`,
				Message:    "name must be other-pod",
			}},
		},
	}
	policyData := engineapi.NewValidatingAdmissionPolicyData(policy, vapBinding("warn-binding", admissionregistrationv1.Warn))
	resp, err := Validate(policyData, resource, resource.GroupVersionKind(), gvr, map[string]map[string]string{}, nil, &authenticationv1.UserInfo{}, true)
	assert.NilError(t, err)
	assert.Equal(t, 1, len(resp.PolicyResponse.Rules))
	rule := resp.PolicyResponse.Rules[0]
	assert.Equal(t, engineapi.RuleStatusWarn, rule.Status())
	assert.Equal(t, "name must be other-pod", rule.Message())
	assert.Equal(t, "Warn", rule.Properties()[vapValidationActionsProperty])
	assert.Equal(t, "true", rule.Properties()[vapAuditAnnotationProperty])
}

// TestMergeVAPRuleResponses_PriorityOrdering pins the merge helper itself: error > fail > warn >
// skip > pass, independent of insertion order.
func TestMergeVAPRuleResponses_PriorityOrdering(t *testing.T) {
	binding := func(name string) *admissionregistrationv1.ValidatingAdmissionPolicyBinding {
		b := vapBinding(name, admissionregistrationv1.Deny)
		return &b
	}
	rule := func(status engineapi.RuleStatus, name string) engineapi.RuleResponse {
		var resp *engineapi.RuleResponse
		switch status {
		case engineapi.RuleStatusError:
			resp = engineapi.RuleError("p", engineapi.Validation, name, nil, nil)
		case engineapi.RuleStatusFail:
			resp = engineapi.RuleFail("p", engineapi.Validation, name, nil)
		case engineapi.RuleStatusWarn:
			resp = engineapi.RuleWarn("p", engineapi.Validation, name, nil)
		case engineapi.RuleStatusSkip:
			resp = engineapi.RuleSkip("p", engineapi.Validation, name, nil)
		default:
			resp = engineapi.RulePass("p", engineapi.Validation, name, nil)
		}
		return *resp.WithVAPBinding(binding(name))
	}
	inserted := []engineapi.RuleResponse{
		rule(engineapi.RuleStatusPass, "pass-binding"),
		rule(engineapi.RuleStatusWarn, "warn-binding"),
		rule(engineapi.RuleStatusFail, "fail-binding"),
		rule(engineapi.RuleStatusError, "error-binding"),
		rule(engineapi.RuleStatusSkip, "skip-binding"),
	}
	merged := mergeVAPRuleResponses(nil, inserted...)
	assert.Equal(t, 5, len(merged))
	expected := []engineapi.RuleStatus{
		engineapi.RuleStatusError,
		engineapi.RuleStatusFail,
		engineapi.RuleStatusWarn,
		engineapi.RuleStatusSkip,
		engineapi.RuleStatusPass,
	}
	for i, want := range expected {
		assert.Equal(t, want, merged[i].Status())
	}

	// re-adding the same binding/status/message must not duplicate entries
	again := mergeVAPRuleResponses(merged, rule(engineapi.RuleStatusFail, "fail-binding"))
	assert.Equal(t, 5, len(again))
}
