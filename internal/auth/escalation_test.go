package auth

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// adminStore adds the administration side to fakeStore: named roles with
// grants, and accounts that hold them. It records what reached storage so a
// refused change can be shown never to have got there.
type adminStore struct {
	*fakeStore
	roleList []Role
	users    []ManagedUser
	writes   []string
}

func newAdminStore() *adminStore {
	everything := func(surface Surface) Grant { return Grant{Permission: PermissionAll, Surface: surface} }
	return &adminStore{
		fakeStore: newFakeStore(),
		roleList: []Role{
			{ID: 1, Name: "Administrator", BuiltIn: true, Grants: []Grant{everything(SurfaceWeb), everything(SurfaceAPI)}},
			{ID: 2, Name: "User Managers", Grants: []Grant{
				{Permission: PermissionUsersRead, Surface: SurfaceWeb},
				{Permission: PermissionUsersWrite, Surface: SurfaceWeb},
				{Permission: PermissionLogsRead, Surface: SurfaceWeb},
			}},
			{ID: 3, Name: "Log Readers", Grants: []Grant{{Permission: PermissionLogsRead, Surface: SurfaceWeb}}},
		},
		users: []ManagedUser{
			{ID: 10, Username: "root", Roles: []string{"Administrator"}},
			{ID: 11, Username: "manager", Roles: []string{"User Managers"}},
			{ID: 12, Username: "reader", Roles: []string{"Log Readers"}},
		},
	}
}

func (store *adminStore) record(write string) error {
	store.writes = append(store.writes, write)
	return nil
}

func (store *adminStore) ListUsers(context.Context) ([]ManagedUser, error) { return store.users, nil }
func (store *adminStore) ListRoles(context.Context) ([]Role, error)        { return store.roleList, nil }
func (store *adminStore) ListSessions(context.Context, time.Time) ([]Session, error) {
	return nil, nil
}
func (store *adminStore) ListAPITokens(context.Context, time.Time) ([]APIToken, error) {
	return nil, nil
}
func (store *adminStore) ListAuditRecords(context.Context, int) ([]AuditRecord, error) {
	return nil, nil
}
func (store *adminStore) CreateUser(_ context.Context, username, _, _, _ string, _ []string, _ time.Time) (ManagedUser, error) {
	return ManagedUser{}, store.record("create user " + username)
}
func (store *adminStore) RolesHaveSurface(context.Context, []string, Surface) (bool, error) {
	return false, nil
}
func (store *adminStore) UpdateUserProfile(context.Context, int64, string, string, string, time.Time) error {
	return store.record("profile")
}
func (store *adminStore) SetUserRoles(context.Context, int64, []string, time.Time) error {
	return store.record("roles")
}
func (store *adminStore) SetUserDisabled(context.Context, int64, bool, time.Time) error {
	return store.record("disable")
}
func (store *adminStore) SetUserPassword(context.Context, int64, string, time.Time) error {
	return store.record("password")
}
func (store *adminStore) DeleteUser(context.Context, int64) error { return store.record("delete user") }
func (store *adminStore) CreateRole(_ context.Context, name, _ string, _ []Grant, _ time.Time) (Role, error) {
	return Role{}, store.record("create role " + name)
}
func (store *adminStore) SetRoleGrants(context.Context, int64, []Grant, time.Time) error {
	return store.record("grants")
}
func (store *adminStore) DeleteRole(context.Context, int64) error { return store.record("delete role") }
func (store *adminStore) RevokeSession(context.Context, string) error {
	return store.record("revoke session")
}
func (store *adminStore) DeleteAPIToken(context.Context, int64) error {
	return store.record("revoke token")
}
func (store *adminStore) SetPasswordLogin(context.Context, int64, bool, time.Time) error {
	return store.record("password login")
}
func (store *adminStore) UnlinkIdentity(context.Context, int64, string) error {
	return store.record("unlink")
}

func principalFor(store *adminStore, userID int64) Principal {
	principal := Principal{UserID: userID, Surface: SurfaceWeb}
	for _, user := range store.users {
		if user.ID != userID {
			continue
		}
		for _, role := range store.roleList {
			if slices.Contains(user.Roles, role.Name) {
				principal.Grants = append(principal.Grants, role.Grants...)
			}
		}
	}
	principal.Permissions = grantPermissions(principal.Grants)
	return principal
}

func newAdminService(t *testing.T) (*Service, *adminStore) {
	t.Helper()
	store := newAdminStore()
	service, err := NewService(store, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return service, store
}

// users.write is for running accounts. A holder who isn't an administrator
// must not be able to make themselves one, by any of the routes that used to
// work: widen their own group, join Administrator, make a group with "*" and
// join it, or take over an administrator's account.
func TestUsersWriteCannotReachBeyondItsOwnAccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const password = "correct horse battery staple"
	everything := []Grant{{Permission: PermissionAll, Surface: SurfaceWeb}}
	for _, test := range []struct {
		name   string
		change func(*Service, Principal) error
	}{
		{"widen own group", func(service *Service, manager Principal) error {
			return service.SetRoleGrants(ctx, manager, 2, everything, "", "")
		}},
		{"make an all-powerful group", func(service *Service, manager Principal) error {
			return service.CreateRole(ctx, manager, "Backdoor", "", everything, "", "")
		}},
		{"join Administrator", func(service *Service, manager Principal) error {
			return service.SetUserRoles(ctx, manager, 11, []string{"User Managers", "Administrator"}, "", "")
		}},
		{"create an administrator", func(service *Service, manager Principal) error {
			return service.CreateUser(ctx, manager, "sidekick", "", "", password, []string{"Administrator"}, "", "")
		}},
		{"reset an administrator's password", func(service *Service, manager Principal) error {
			return service.SetUserPassword(ctx, manager, 10, password, "", "")
		}},
		{"rename an administrator", func(service *Service, manager Principal) error {
			return service.UpdateUserProfile(ctx, manager, 10, "root", "Root", "", "", "")
		}},
		{"demote an administrator", func(service *Service, manager Principal) error {
			return service.SetUserRoles(ctx, manager, 10, []string{"Log Readers"}, "", "")
		}},
		{"disable an administrator", func(service *Service, manager Principal) error {
			return service.SetUserDisabled(ctx, manager, 10, true, "", "")
		}},
		{"turn off an administrator's password", func(service *Service, manager Principal) error {
			return service.SetPasswordLogin(ctx, manager, 10, false, "", "")
		}},
		{"unlink an administrator's sign-in", func(service *Service, manager Principal) error {
			return service.UnlinkIdentity(ctx, manager, 10, "google", "", "")
		}},
		{"delete an administrator", func(service *Service, manager Principal) error {
			return service.DeleteUser(ctx, manager, 10, "", "")
		}},
		{"empty the Administrator group", func(service *Service, manager Principal) error {
			return service.SetRoleGrants(ctx, manager, 1, []Grant{{Permission: PermissionLogsRead, Surface: SurfaceWeb}}, "", "")
		}},
		{"delete the Administrator group", func(service *Service, manager Principal) error {
			return service.DeleteRole(ctx, manager, 1, "", "")
		}},
		{"mint a token for an administrator", func(service *Service, manager Principal) error {
			_, _, err := service.CreateAPIToken(ctx, manager, 10, "mine now", []string{"Administrator"}, APITokenExpiration{Lifetime: time.Hour}, "", "")
			return err
		}},
		{"grant API access the caller lacks", func(service *Service, manager Principal) error {
			return service.CreateRole(ctx, manager, "API Logs", "", []Grant{{Permission: PermissionLogsRead, Surface: SurfaceAPI}}, "", "")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			service, store := newAdminService(t)
			err := test.change(service, principalFor(store, 11))
			if !errors.Is(err, ErrBeyondOwnAccess) {
				t.Fatalf("error = %v, want ErrBeyondOwnAccess", err)
			}
			if len(store.writes) != 0 {
				t.Fatalf("storage saw %v", store.writes)
			}
		})
	}
}

// Inside its own access, users.write works as before, and an administrator
// is never held back.
func TestUsersWriteStillManagesWhatItHolds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	service, store := newAdminService(t)
	manager := principalFor(store, 11)
	steps := []error{
		service.CreateRole(ctx, manager, "Readers Too", "", []Grant{{Permission: PermissionLogsRead, Surface: SurfaceWeb}}, "", ""),
		service.SetUserRoles(ctx, manager, 12, []string{"Log Readers", "User Managers"}, "", ""),
		service.SetUserPassword(ctx, manager, 12, "correct horse battery staple", "", ""),
		service.UpdateUserProfile(ctx, manager, 11, "manager", "Me", "", "", ""),
		service.SetRoleGrants(ctx, manager, 3, []Grant{{Permission: PermissionUsersRead, Surface: SurfaceWeb}}, "", ""),
		service.DeleteUser(ctx, manager, 12, "", ""),
	}
	for index, err := range steps {
		if err != nil {
			t.Fatalf("step %d: %v", index, err)
		}
	}
	root := principalFor(store, 10)
	if err := service.SetRoleGrants(ctx, root, 2, []Grant{{Permission: PermissionAll, Surface: SurfaceAPI}}, "", ""); err != nil {
		t.Fatalf("administrator was refused: %v", err)
	}
	if err := service.SetUserPassword(ctx, root, 10, "correct horse battery staple", "", ""); err != nil {
		t.Fatalf("administrator was refused their own password: %v", err)
	}
	if len(store.writes) != 8 {
		t.Fatalf("storage saw %d writes (%v), want 8", len(store.writes), store.writes)
	}
}

func TestHoldsGrantMatchesSurfaceAndZones(t *testing.T) {
	t.Parallel()
	principal := Principal{Grants: []Grant{
		{Permission: PermissionZonesRead, Surface: SurfaceWeb, ResourceType: ResourceZone, ResourceID: ResourceAll},
		{Permission: PermissionZonesRecords, Surface: SurfaceWeb, ResourceType: ResourceZone, ResourceID: "zone_one"},
	}}
	for _, test := range []struct {
		grant Grant
		want  bool
	}{
		{Grant{Permission: PermissionZonesRead, Surface: SurfaceWeb, ResourceType: ResourceZone, ResourceID: "zone_two"}, true},
		{Grant{Permission: PermissionZonesRead, Surface: SurfaceWeb, ResourceType: ResourceZone, ResourceID: ResourceAll}, true},
		{Grant{Permission: PermissionZonesRead, Surface: SurfaceAPI, ResourceType: ResourceZone, ResourceID: "zone_two"}, false},
		{Grant{Permission: PermissionZonesRecords, Surface: SurfaceWeb, ResourceType: ResourceZone, ResourceID: "zone_one"}, true},
		{Grant{Permission: PermissionZonesRecords, Surface: SurfaceWeb, ResourceType: ResourceZone, ResourceID: "zone_two"}, false},
		{Grant{Permission: PermissionZonesRecords, Surface: SurfaceWeb, ResourceType: ResourceZone, ResourceID: ResourceAll}, false},
		{Grant{Permission: PermissionAll, Surface: SurfaceWeb}, false},
	} {
		if got := holdsGrant(principal, test.grant); got != test.want {
			t.Errorf("holdsGrant(%+v) = %t, want %t", test.grant, got, test.want)
		}
	}
}
