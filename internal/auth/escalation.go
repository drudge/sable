package auth

import (
	"context"
	"errors"
	"slices"
)

// ErrBeyondOwnAccess refuses an administration change that would hand out,
// or reach, access the caller doesn't hold. users.write is meant for running
// accounts, not for promoting oneself: without this, a holder could give
// their own group "*", join Administrator, or reset an administrator's
// password and sign in as them.
var ErrBeyondOwnAccess = errors.New("you can only grant or manage access you hold yourself")

// holdsGrant reports whether principal holds grant itself, on the same
// surface and over at least the same zones.
func holdsGrant(principal Principal, grant Grant) bool {
	if slices.Contains(principal.Permissions, PermissionAll) {
		return true
	}
	if len(principal.Grants) == 0 {
		return slices.Contains(principal.Permissions, grant.Permission)
	}
	return slices.ContainsFunc(principal.Grants, func(held Grant) bool {
		if held.Surface != grant.Surface {
			return false
		}
		if held.Permission == PermissionAll {
			return true
		}
		return held.Permission == grant.Permission && held.ResourceType == grant.ResourceType &&
			(held.ResourceID == grant.ResourceID || held.ResourceID == ResourceAll)
	})
}

// fullAccess reports whether principal holds everything, so no change is
// beyond it and the lookups below can be skipped.
func fullAccess(principal Principal) bool {
	return holdsGrant(principal, Grant{Permission: PermissionAll, Surface: SurfaceWeb}) &&
		holdsGrant(principal, Grant{Permission: PermissionAll, Surface: SurfaceAPI})
}

func requireHeld(principal Principal, grants []Grant) error {
	for _, grant := range grants {
		if !holdsGrant(principal, grant) {
			return ErrBeyondOwnAccess
		}
	}
	return nil
}

// requireRolesHeld refuses when any of the named roles carries a grant the
// caller lacks. A name that matches no role is left for the store to refuse.
func requireRolesHeld(ctx context.Context, store AdministrationStore, principal Principal, names []string) error {
	if fullAccess(principal) {
		return nil
	}
	roles, err := store.ListRoles(ctx)
	if err != nil {
		return err
	}
	for _, role := range roles {
		if slices.Contains(names, role.Name) {
			if err := requireHeld(principal, role.Grants); err != nil {
				return err
			}
		}
	}
	return nil
}

// requireRoleHeld is requireRolesHeld for one role named by ID.
func requireRoleHeld(ctx context.Context, store AdministrationStore, principal Principal, roleID int64) error {
	if fullAccess(principal) {
		return nil
	}
	roles, err := store.ListRoles(ctx)
	if err != nil {
		return err
	}
	for _, role := range roles {
		if role.ID == roleID {
			return requireHeld(principal, role.Grants)
		}
	}
	return nil
}

// requireUserHeld refuses to manage an account with access the caller lacks:
// changing its password, roles, profile or sign-in, disabling or deleting it.
// An unknown ID is left for the store to refuse.
func requireUserHeld(ctx context.Context, store AdministrationStore, principal Principal, userID int64) error {
	if fullAccess(principal) {
		return nil
	}
	users, err := store.ListUsers(ctx)
	if err != nil {
		return err
	}
	for _, user := range users {
		if user.ID == userID {
			return requireRolesHeld(ctx, store, principal, user.Roles)
		}
	}
	return nil
}
