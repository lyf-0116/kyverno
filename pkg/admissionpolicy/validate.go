package admissionpolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	celmatching "github.com/kyverno/kyverno/pkg/cel/matching"
	"github.com/kyverno/kyverno/pkg/clients/dclient"
	"github.com/kyverno/kyverno/pkg/engine/adapters"
	engineapi "github.com/kyverno/kyverno/pkg/engine/api"
	datautils "github.com/kyverno/kyverno/pkg/utils/data"
	kubeutils "github.com/kyverno/kyverno/pkg/utils/kube"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/policy/generic"
	"k8s.io/apiserver/pkg/admission/plugin/policy/matching"
	"k8s.io/apiserver/pkg/admission/plugin/policy/validating"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/matchconditions"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
)

// property keys carried on VAP rule responses so the report layer can render
// binding enforcement details without re-evaluating the policy.
const (
	vapValidationActionsProperty = "validationActions"
	vapAuditAnnotationProperty   = "auditAnnotation"
)

// vapRuleRank orders VAP rule outcomes when several bindings of the same policy
// apply to one resource. A binding only produces one outcome, but a resource can
// be matched by several bindings: reporting pass would declare compliance while
// another binding denies, and reporting deny would make an audit-only binding
// block changes. The most severe outcome therefore wins, while warn/audit
// outcomes stay distinct from hard failures.
var vapRuleRank = map[engineapi.RuleStatus]int{
	engineapi.RuleStatusError: 5,
	engineapi.RuleStatusFail:  4,
	engineapi.RuleStatusWarn:  3,
	engineapi.RuleStatusSkip:  2,
	engineapi.RuleStatusPass:  1,
}

func GetKinds(matchResources *admissionregistrationv1.MatchResources, mapper meta.RESTMapper) []string {
	if matchResources == nil {
		return nil
	}

	var kindList []string
	for _, rule := range matchResources.ResourceRules {
		if len(rule.APIGroups) == 0 || len(rule.APIVersions) == 0 {
			continue
		}

		for _, group := range rule.APIGroups {
			for _, version := range rule.APIVersions {
				for _, resource := range rule.Resources {
					kinds, err := resolveKinds(group, version, resource, mapper)
					if err != nil {
						vapLogger.Error(err, fmt.Sprintf("failed to resolve kind for group %s, version %s, resource %s", group, version, resource))
						continue
					}
					kindList = append(kindList, kinds...)
				}
			}
		}
	}
	return kindList
}

func GetGVRs(matchResources *admissionregistrationv1.MatchResources, mapper meta.RESTMapper) []schema.GroupVersionResource {
	if matchResources == nil {
		return nil
	}

	var gvrList []schema.GroupVersionResource
	for _, rule := range matchResources.ResourceRules {
		if len(rule.APIGroups) == 0 || len(rule.APIVersions) == 0 {
			continue
		}

		for _, group := range rule.APIGroups {
			for _, version := range rule.APIVersions {
				for _, resource := range rule.Resources {
					// these go straight into a GVR with no mapper lookup, and the dynamic
					// client joins them into the request path with path.Join, which resolves
					// ".." - skip rather than reinterpret, so an inert rule stays inert
					if isUnsafeGVRSegment(group, true) || isUnsafeGVRSegment(version, false) || isUnsafeGVRSegment(resource, false) {
						vapLogger.Error(errors.New("unsafe api path segment"), fmt.Sprintf("skipping resource for group %s, version %s, resource %s", group, version, resource))
						continue
					}
					gvrList = append(gvrList, schema.GroupVersionResource{Group: group, Version: version, Resource: resource})
				}
			}
		}
	}
	return gvrList
}

// isUnsafeGVRSegment reports whether a policy-supplied GVR component cannot be
// used as a URL path segment. Only the core API group may be empty; an empty
// version or resource would be collapsed by path.Join and address a different
// API path (e.g. /api/v1 when resource is empty).
func isUnsafeGVRSegment(value string, allowEmpty bool) bool {
	if value == "" {
		return !allowEmpty
	}
	return dclient.ValidatePathSegment("resource", value) != nil
}

func resolveKinds(group, version, resource string, mapper meta.RESTMapper) ([]string, error) {
	var kinds []string

	formatGVK := func(gvk schema.GroupVersionKind, subresource string) string {
		var parts []string
		if gvk.Group != "" {
			parts = append(parts, gvk.Group)
		}
		parts = append(parts, gvk.Version, gvk.Kind)
		if subresource != "" {
			parts = append(parts, subresource)
		}
		return strings.Join(parts, "/")
	}

	switch {
	case group == "*" || version == "*" || resource == "*":
		gvrList, err := mapper.ResourcesFor(schema.GroupVersionResource{
			Group: group, Version: version, Resource: resource,
		})
		if err != nil {
			return nil, fmt.Errorf("list resources failed for %s/%s/%s: %w", group, version, resource, err)
		}
		for _, gvr := range gvrList {
			gvk, err := mapper.KindFor(gvr)
			if err != nil {
				return nil, fmt.Errorf("kind lookup failed for %v: %w", gvr, err)
			}
			kinds = append(kinds, formatGVK(gvk, ""))
		}
	case kubeutils.IsSubresource(resource):
		parts := strings.SplitN(resource, "/", 2)
		mainResource, subResource := parts[0], parts[1]
		gvr := schema.GroupVersionResource{Group: group, Version: version, Resource: mainResource}
		gvk, err := mapper.KindFor(gvr)
		if err != nil {
			return nil, fmt.Errorf("mapping gvr %v to gvk failed: %w", gvr, err)
		}
		kinds = append(kinds, formatGVK(gvk, subResource))
	default:
		gvr := schema.GroupVersionResource{Group: group, Version: version, Resource: resource}
		gvk, err := mapper.KindFor(gvr)
		if err != nil {
			return nil, fmt.Errorf("mapping gvr %v to gvk failed: %w", gvr, err)
		}
		kinds = append(kinds, formatGVK(gvk, ""))
	}

	return kinds, nil
}

func Validate(
	policyData *engineapi.ValidatingAdmissionPolicyData,
	resource unstructured.Unstructured,
	gvk schema.GroupVersionKind,
	gvr schema.GroupVersionResource,
	namespaceSelectorMap map[string]map[string]string,
	client dclient.Interface,
	userInfo *authenticationv1.UserInfo,
	isFake bool,
) (engineapi.EngineResponse, error) {
	var (
		resPath       = fmt.Sprintf("%s/%s/%s", resource.GetNamespace(), resource.GetKind(), resource.GetName())
		policy        = policyData.GetDefinition()
		bindings      = policyData.GetBindings()
		namespace     = &corev1.Namespace{}
		namespaceName = resource.GetNamespace()
	)

	if gvk.Kind == "Namespace" && gvk.Version == "v1" && gvk.Group == "" {
		namespaceName = ""
	}

	if namespaceName != "" {
		namespace = &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   namespaceName,
				Labels: namespaceSelectorMap[namespaceName],
			},
		}
	}
	user := ResolveUser(userInfo)
	a := admission.NewAttributesRecord(resource.DeepCopyObject(), nil, gvk, resource.GetNamespace(), resource.GetName(), gvr, "", admission.Create, nil, false, user)

	if len(bindings) == 0 {
		return processVAPNoBindings(policy, resource, namespace, a, resPath)
	}

	if client != nil && !isFake {
		return processVAPWithClient(policy, bindings, resource, namespaceName, namespace, client, a, resPath)
	}

	return processVAPWithoutClient(policy, bindings, resource, namespace, policyData.GetParams(), a, resPath)
}

func processVAPNoBindings(policy *admissionregistrationv1.ValidatingAdmissionPolicy, resource unstructured.Unstructured, namespace *corev1.Namespace, a admission.Attributes, resPath string) (engineapi.EngineResponse, error) {
	matcher := celmatching.NewMatcher()
	isMatch, err := matcher.Match(&celmatching.MatchCriteria{Constraints: policy.Spec.MatchConstraints}, a, namespace)
	er := engineapi.NewEngineResponse(resource, engineapi.NewValidatingAdmissionPolicy(policy), nil)

	if err != nil {
		vapLogger.Error(err, "failed to match resource against validatingadmissionpolicy constraints", "policy", policy.GetName(), "resource", resPath)
		return er, err
	}
	if !isMatch {
		return er, nil
	}

	vapLogger.V(3).Info("applying validatingadmissionpolicy to resource", "policy", policy.GetName(), "resource", resPath)
	er, err = validateResource(policy, nil, resource, nil, namespace, a)
	if err != nil {
		vapLogger.Error(err, "failed to validate resource with validatingadmissionpolicy", "policy", policy.GetName(), "resource", resPath)
		return er, err
	}
	return er, nil
}

func processVAPWithClient(policy *admissionregistrationv1.ValidatingAdmissionPolicy, bindings []admissionregistrationv1.ValidatingAdmissionPolicyBinding, resource unstructured.Unstructured, namespaceName string, namespace *corev1.Namespace, client dclient.Interface, a admission.Attributes, resPath string) (engineapi.EngineResponse, error) {
	nsLister := NewCustomNamespaceLister(client)
	matcher := generic.NewPolicyMatcher(matching.NewMatcher(nsLister, client.GetKubeClient()))
	o := admission.NewObjectInterfacesFromScheme(runtime.NewScheme())
	er := engineapi.NewEngineResponse(resource, engineapi.NewValidatingAdmissionPolicy(policy), nil)

	// the two nil checks and the addition of an empty selector are needed for policies that specify no namespaceSelector or objectSelector.
	// during parsing those selectors in the DefinitionMatches function, if they are nil, they skip all resources.
	// this should be moved to upstream k8s. see: https://github.com/kubernetes/kubernetes/pull/133575
	if policy.Spec.MatchConstraints != nil {
		if policy.Spec.MatchConstraints.NamespaceSelector == nil {
			policy.Spec.MatchConstraints.NamespaceSelector = &metav1.LabelSelector{}
		}
		if policy.Spec.MatchConstraints.ObjectSelector == nil {
			policy.Spec.MatchConstraints.ObjectSelector = &metav1.LabelSelector{}
		}
	}

	isMatch, _, _, err := matcher.DefinitionMatches(a, o, validating.NewValidatingAdmissionPolicyAccessor(policy))
	if err != nil {
		vapLogger.Error(err, "failed to match policy definition for validatingadmissionpolicy", "policy", policy.GetName(), "resource", resPath)
		return er, err
	}
	if !isMatch {
		return er, nil
	}

	if namespaceName != "" {
		namespace, err = client.GetKubeClient().CoreV1().Namespaces().Get(context.TODO(), namespaceName, metav1.GetOptions{})
		if err != nil {
			vapLogger.Error(err, "failed to get namespace for validatingadmissionpolicy", "policy", policy.GetName(), "namespace", namespaceName, "resource", resPath)
			return er, err
		}
	}

	var rules []engineapi.RuleResponse
	for i, binding := range bindings {
		if binding.Spec.MatchResources != nil {
			if binding.Spec.MatchResources.NamespaceSelector == nil {
				binding.Spec.MatchResources.NamespaceSelector = &metav1.LabelSelector{}
			}
			if binding.Spec.MatchResources.ObjectSelector == nil {
				binding.Spec.MatchResources.ObjectSelector = &metav1.LabelSelector{}
			}
		}

		isMatch, err := matcher.BindingMatches(a, o, validating.NewValidatingAdmissionPolicyBindingAccessor(&binding))
		if err != nil {
			vapLogger.Error(err, "failed to match policy binding for validatingadmissionpolicy", "policy", policy.GetName(), "binding", binding.GetName(), "resource", resPath)
			continue
		}
		if !isMatch {
			continue
		}

		var matchedParams runtime.Object
		if binding.Spec.ParamRef != nil {
			params, err := CollectParams(context.TODO(), adapters.Client(client), policy.Spec.ParamKind, binding.Spec.ParamRef, namespace.Name)
			if err != nil {
				vapLogger.Error(err, "failed to collect params for validatingadmissionpolicy", "policy", policy.GetName(), "binding", binding.GetName(), "resource", resPath)
				rules = mergeVAPRuleResponses(rules, vapBindingRuleFailure(policy, &bindings[i], err)...)
				continue
			}

			// a selector being present in the binding is the only case in which params will contain more than 1 entry
			if len(params) > 1 {
				paramList := &unstructured.UnstructuredList{}
				for _, p := range params {
					unstructuredMap, _ := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
					obj := &unstructured.Unstructured{Object: unstructuredMap}
					paramList.Items = append(paramList.Items, *obj)
				}
				matchedParams = paramList
			} else {
				matchedParams = params[0]
			}
		}
		engineResponse, err := validateResource(policy, &bindings[i], resource, matchedParams, namespace, a)
		if err != nil {
			vapLogger.Error(err, "failed to validate resource for validatingadmissionpolicy", "policy", policy.GetName(), "binding", binding.GetName(), "resource", resPath)
			if len(engineResponse.PolicyResponse.Rules) == 0 {
				rules = mergeVAPRuleResponses(rules, vapBindingRuleFailure(policy, &bindings[i], err)...)
			} else {
				rules = mergeVAPRuleResponses(rules, engineResponse.PolicyResponse.Rules...)
			}
			continue
		}
		rules = mergeVAPRuleResponses(rules, engineResponse.PolicyResponse.Rules...)
	}
	return er.WithPolicyResponse(engineapi.PolicyResponse{Rules: rules}), nil
}

func processVAPWithoutClient(policy *admissionregistrationv1.ValidatingAdmissionPolicy, bindings []admissionregistrationv1.ValidatingAdmissionPolicyBinding, resource unstructured.Unstructured, namespace *corev1.Namespace, params []runtime.Object, a admission.Attributes, resPath string) (engineapi.EngineResponse, error) {
	matcher := celmatching.NewMatcher()
	er := engineapi.NewEngineResponse(resource, engineapi.NewValidatingAdmissionPolicy(policy), nil)

	var rules []engineapi.RuleResponse
	for i, binding := range bindings {
		if binding.Spec.MatchResources != nil {
			bindingMatches, err := matcher.Match(&celmatching.MatchCriteria{Constraints: binding.Spec.MatchResources}, a, namespace)
			if err != nil {
				vapLogger.Error(err, "failed to match binding resources for validatingadmissionpolicy", "policy", policy.GetName(), "binding", binding.GetName(), "resource", resPath)
				continue
			}
			if !bindingMatches {
				continue
			}
		}
		var matchedParams runtime.Object
		if binding.Spec.ParamRef != nil {
			paramList := &unstructured.UnstructuredList{}
			for _, param := range params {
				unstructuredMap, _ := runtime.DefaultUnstructuredConverter.ToUnstructured(param)
				obj := &unstructured.Unstructured{Object: unstructuredMap}
				if matchesSelector(obj, binding.Spec.ParamRef) {
					// if there is no selector, the binding will match the first resource only. match the first resource and exit
					if binding.Spec.ParamRef.Selector == nil {
						matchedParams = obj
						break
					}
					paramList.Items = append(paramList.Items, *obj)
				}
			}
			// if there were resources in the parameter list, use it as the matched params
			if len(paramList.Items) != 0 {
				matchedParams = paramList
			}
		}
		engineResponse, err := validateResource(policy, &bindings[i], resource, matchedParams, namespace, a)
		if err != nil {
			vapLogger.Error(err, "failed to validate resource for validatingadmissionpolicy", "policy", policy.GetName(), "binding", binding.GetName(), "resource", resPath)
			if len(engineResponse.PolicyResponse.Rules) == 0 {
				rules = mergeVAPRuleResponses(rules, vapBindingRuleFailure(policy, &bindings[i], err)...)
			} else {
				rules = mergeVAPRuleResponses(rules, engineResponse.PolicyResponse.Rules...)
			}
			continue
		}
		rules = mergeVAPRuleResponses(rules, engineResponse.PolicyResponse.Rules...)
	}
	return er.WithPolicyResponse(engineapi.PolicyResponse{Rules: rules}), nil
}

func validateResource(
	policy *admissionregistrationv1.ValidatingAdmissionPolicy,
	binding *admissionregistrationv1.ValidatingAdmissionPolicyBinding,
	resource unstructured.Unstructured,
	parameterResource runtime.Object,
	namespace *corev1.Namespace,
	a admission.Attributes,
) (engineapi.EngineResponse, error) {
	startTime := time.Now()

	engineResponse := engineapi.NewEngineResponse(resource, engineapi.NewValidatingAdmissionPolicy(policy), nil)
	policyResp := engineapi.NewPolicyResponse()
	var ruleResp *engineapi.RuleResponse

	// compile CEL expressions
	compiler, err := NewCompiler(policy.Spec.MatchConditions, policy.Spec.Variables)
	if err != nil {
		vapLogger.Error(err, "failed to create compiler for validatingadmissionpolicy", "policy", policy.GetName(), "resource", fmt.Sprintf("%s/%s/%s", resource.GetNamespace(), resource.GetKind(), resource.GetName()))
		return engineResponse, err
	}
	compiler.WithValidations(policy.Spec.Validations)
	compiler.WithAuditAnnotations(policy.Spec.AuditAnnotations)

	hasParam := policy.Spec.ParamKind != nil
	optionalVars := cel.OptionalVariableDeclarations{HasParams: hasParam, HasAuthorizer: false}
	compiler.CompileVariables(optionalVars)

	var matchPolicy admissionregistrationv1.MatchPolicyType
	if policy.Spec.MatchConstraints == nil || policy.Spec.MatchConstraints.MatchPolicy == nil {
		matchPolicy = admissionregistrationv1.Equivalent
	} else {
		matchPolicy = *policy.Spec.MatchConstraints.MatchPolicy
	}

	newMatcher := matchconditions.NewMatcher(compiler.CompileMatchConditions(optionalVars), policy.Spec.FailurePolicy, "", string(matchPolicy), "")
	validator := validating.NewValidator(
		compiler.CompileValidations(optionalVars),
		newMatcher,
		compiler.CompileAuditAnnotationsExpressions(optionalVars),
		compiler.CompileMessageExpressions(optionalVars),
		policy.Spec.FailurePolicy,
		nil,
	)
	versionedAttr, _ := admission.NewVersionedAttributes(a, a.GetKind(), nil)
	validateResult := validator.Validate(context.TODO(), a.GetResource(), versionedAttr, parameterResource, namespace, celconfig.RuntimeCELCostBudget, nil)

	// no validations are returned if match conditions aren't met
	if datautils.DeepEqual(validateResult, validating.ValidateResult{}) {
		ruleResp = engineapi.RuleSkip(policy.GetName(), engineapi.Validation, "match conditions aren't met", nil).WithSkipReason(engineapi.SkipReasonMatchConditions)
	} else {
		ruleResp = evaluateVAPDecisions(policy, binding, validateResult)
	}

	if binding != nil {
		ruleResp = ruleResp.WithVAPBinding(binding)
	}
	policyResp.Add(engineapi.NewExecutionStats(startTime, time.Now()), *ruleResp)
	engineResponse = engineResponse.WithPolicyResponse(policyResp)

	return engineResponse, nil
}

// evaluateVAPDecisions turns the upstream validator decisions into a single Kyverno rule response.
//
// Upstream already maps evaluation errors onto a deny/admit action according to the policy's
// FailurePolicy, but that mapping must be re-checked against the binding's ValidationActions:
//   - EvalError with FailurePolicy=Ignore is an admitted outcome, not a pass. Reporting pass would
//     claim compliance for a resource the policy could not actually evaluate.
//   - EvalError with FailurePolicy=Fail is enforced like a validation failure through the binding
//     actions (Deny/Warn/Audit).
//   - EvalDeny follows the same binding action routing. A binding that only declares Audit (or Warn)
//     must therefore never surface as a hard fail, otherwise background reports would block changes
//     the API server itself would admit.
func evaluateVAPDecisions(
	policy *admissionregistrationv1.ValidatingAdmissionPolicy,
	binding *admissionregistrationv1.ValidatingAdmissionPolicyBinding,
	validateResult validating.ValidateResult,
) *engineapi.RuleResponse {
	var (
		denyDecision  *validating.PolicyDecision
		errorDecision *validating.PolicyDecision
	)
	for i := range validateResult.Decisions {
		decision := &validateResult.Decisions[i]
		switch decision.Evaluation {
		case validating.EvalError:
			vapLogger.Error(nil, "validation evaluation error for validatingadmissionpolicy", "policy", policy.GetName(), "message", decision.Message)
			if errorDecision == nil {
				errorDecision = decision
			}
		case validating.EvalDeny:
			vapLogger.V(2).Info("validation denied for validatingadmissionpolicy", "policy", policy.GetName(), "message", decision.Message)
			if denyDecision == nil {
				denyDecision = decision
			}
		}
	}

	// error outcomes take precedence over plain denials: an unevaluated policy must not be
	// hidden behind another validation that happened to fail.
	switch {
	case errorDecision != nil && isFailurePolicyFail(policy):
		return vapFailureRuleResponse(policy, binding, *errorDecision, true)
	case errorDecision != nil:
		// FailurePolicy=Ignore: the request is admitted, but the evaluation did not run.
		// Surface it as a skip carrying the reason rather than declaring compliance.
		return engineapi.RuleSkip(policy.GetName(), engineapi.Validation, errorDecision.Message, nil).
			WithProperties(vapRuleProperties(binding, vapAuditAnnotationProperty))
	case denyDecision != nil:
		return vapFailureRuleResponse(policy, binding, *denyDecision, false)
	default:
		return engineapi.RulePass(policy.GetName(), engineapi.Validation, "", nil).
			WithProperties(vapRuleProperties(binding, ""))
	}
}

// vapFailureRuleResponse maps an enforced failure (deny or fail-policy error) onto the rule status
// requested by the binding's ValidationActions. EvalError keeps the error status when the binding
// denies, so operators can tell an evaluation failure apart from an actual policy violation.
func vapFailureRuleResponse(
	policy *admissionregistrationv1.ValidatingAdmissionPolicy,
	binding *admissionregistrationv1.ValidatingAdmissionPolicyBinding,
	decision validating.PolicyDecision,
	evaluationError bool,
) *engineapi.RuleResponse {
	properties := vapRuleProperties(binding, vapAuditAnnotationProperty)
	switch {
	case binding == nil || slices.Contains(binding.Spec.ValidationActions, admissionregistrationv1.Deny):
		if evaluationError {
			return engineapi.RuleError(policy.GetName(), engineapi.Validation, decision.Message, nil, properties)
		}
		return engineapi.RuleFail(policy.GetName(), engineapi.Validation, decision.Message, properties)
	case slices.Contains(binding.Spec.ValidationActions, admissionregistrationv1.Warn):
		return engineapi.RuleWarn(policy.GetName(), engineapi.Validation, decision.Message, properties)
	default:
		// audit-only bindings (or a binding with neither Deny nor Warn) never block:
		// the violation is recorded as a warning result carrying the audit annotation marker.
		return engineapi.RuleWarn(policy.GetName(), engineapi.Validation, decision.Message, properties)
	}
}

// vapRuleProperties renders binding enforcement metadata onto the rule response so report
// consumers can see which actions apply and whether the outcome is meant for the audit event.
func vapRuleProperties(binding *admissionregistrationv1.ValidatingAdmissionPolicyBinding, auditAnnotation string) map[string]string {
	properties := map[string]string{}
	if binding != nil && len(binding.Spec.ValidationActions) > 0 {
		actions := make([]string, 0, len(binding.Spec.ValidationActions))
		for _, action := range binding.Spec.ValidationActions {
			actions = append(actions, string(action))
		}
		properties[vapValidationActionsProperty] = strings.Join(actions, ",")
	}
	if auditAnnotation != "" {
		properties[vapAuditAnnotationProperty] = "true"
	}
	if len(properties) == 0 {
		return nil
	}
	return properties
}

func isFailurePolicyFail(policy *admissionregistrationv1.ValidatingAdmissionPolicy) bool {
	return policy.Spec.FailurePolicy == nil || *policy.Spec.FailurePolicy == admissionregistrationv1.Fail
}

// vapBindingRuleFailure represents a binding that matched the resource but could not be evaluated
// (parameter collection or CEL compilation failed). Dropping its outcome would let another
// binding's pass hide the problem, so it is recorded as an evaluation error under FailurePolicy=Fail.
func vapBindingRuleFailure(
	policy *admissionregistrationv1.ValidatingAdmissionPolicy,
	binding *admissionregistrationv1.ValidatingAdmissionPolicyBinding,
	err error,
) []engineapi.RuleResponse {
	properties := vapRuleProperties(binding, vapAuditAnnotationProperty)
	ruleResp := engineapi.RuleError(policy.GetName(), engineapi.Validation, err.Error(), nil, properties)
	if binding != nil {
		ruleResp = ruleResp.WithVAPBinding(binding)
	}
	return []engineapi.RuleResponse{*ruleResp}
}

// mergeVAPRuleResponses combines rule responses produced per binding so that every matched binding
// keeps its own entry, while repeated entries for the same binding and severity do not duplicate.
// Entries are ordered by decreasing severity so callers that only persist the first outcome still
// get deny/error before warn/pass regardless of binding list order.
func mergeVAPRuleResponses(existing []engineapi.RuleResponse, incoming ...engineapi.RuleResponse) []engineapi.RuleResponse {
	for _, rule := range incoming {
		duplicate := false
		for i := range existing {
			if sameVAPRuleResponse(existing[i], rule) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			existing = append(existing, rule)
		}
	}
	slices.SortStableFunc(existing, func(a, b engineapi.RuleResponse) int {
		return vapRuleRank[b.Status()] - vapRuleRank[a.Status()]
	})
	return existing
}

func sameVAPRuleResponse(a, b engineapi.RuleResponse) bool {
	if a.Status() != b.Status() || a.Message() != b.Message() || a.Name() != b.Name() {
		return false
	}
	bindingA, bindingB := a.ValidatingAdmissionPolicyBinding(), b.ValidatingAdmissionPolicyBinding()
	switch {
	case bindingA == nil && bindingB == nil:
		return true
	case bindingA == nil || bindingB == nil:
		return false
	default:
		return bindingA.Name == bindingB.Name
	}
}
