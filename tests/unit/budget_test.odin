package surf

import "core:mem"
import "core:testing"
import "shared:async"

@(test)
budget_error_keeps_each_reason_as_the_cause :: proc(t: ^testing.T) {
	for reason in async.Budget_Scope_Error {
		if reason == .None {
			continue
		}

		error := budget_error(reason)
		testing.expect(t, error_cause(error) == reason)
		testing.expect_value(t, error.phase, .Admission)
		testing.expect_value(t, error.write_effect, .Not_Sent)
	}
}

@(test)
budget_allocator_error_reports_the_union_arm :: proc(t: ^testing.T) {
	testing.expect(t, budget_allocator_error(nil).cause == nil)

	scope: async.Budget_Error = async.Budget_Scope_Error.Limit_Exceeded
	limited := budget_allocator_error(scope)
	testing.expect(t, error_cause(limited) == async.Budget_Scope_Error.Limit_Exceeded)

	outside: async.Budget_Error = async.Budget_Scope_Error.Foreign_Root
	testing.expect(t, error_cause(budget_allocator_error(outside)) == async.Budget_Scope_Error.Foreign_Root)

	handle: async.Budget_Error = async.Budget_Allocator_Error.Invalid_Handle
	testing.expect(t, error_cause(budget_allocator_error(handle)) == async.General_Error.Invalid_Config)

	allocator: async.Budget_Error = mem.Allocator_Error.Out_Of_Memory
	out := budget_allocator_error(allocator)
	testing.expect(t, error_cause(out) == mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, out.phase, .Admission)
}

@(test)
budget_begin_without_a_scope_returns_the_backing_allocator :: proc(t: ^testing.T) {
	ctx, allocator, error := budget_begin({}, {}, context.allocator)
	testing.expect(t, error.cause == nil)
	testing.expect(t, allocator.procedure == context.allocator.procedure)

	coverage, created := async.budget_create_root({})
	testing.expect_value(t, created, .None)
	defer async.budget_release_scope(&coverage)

	_, _, refused := budget_begin({}, coverage, context.allocator)
	testing.expect(t, error_cause(refused) == async.Budget_Scope_Error.Invalid_Config)

	budget_cleanup(&ctx)
}

@(test)
budget_response_moves_coverage_onto_the_response :: proc(t: ^testing.T) {
	coverage, created := async.budget_create_root({})
	testing.expect_value(t, created, .None)

	ctx: Budget_Context
	ctx.coverage = coverage
	response: Response
	budget_response(&ctx, &response)
	testing.expect(t, ctx.coverage == {})
	response_destroy(&response)
}

@(test)
budget_temporary_is_released_with_the_context :: proc(t: ^testing.T) {
	ctx: Budget_Context
	temporary := budget_temporary(&ctx, context.allocator)
	testing.expect(t, temporary.procedure != nil)
	testing.expect(t, ctx.temporary_initialized)
	budget_cleanup(&ctx)
	testing.expect(t, !ctx.temporary_initialized)
}
