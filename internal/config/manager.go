package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pelletier/go-toml/v2"
)

type Snapshot struct {
	Config   Config
	Revision uint64
	LoadedAt time.Time
}

func (manager *Manager) UpdateBlocking(ctx context.Context, mutate func(*Blocking) error) error {
	return manager.Update(ctx, func(candidate *Config) error {
		return mutate(&candidate.Blocking)
	})
}

func (manager *Manager) Update(ctx context.Context, mutate func(*Config) error) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()

	active := manager.current.Load()
	candidate := cloneConfig(active.Config)
	if err := mutate(&candidate); err != nil {
		return err
	}
	candidate.normalize()
	if err := candidate.Validate(); err != nil {
		return err
	}
	if err := errors.Join(NewForwarderErrors(active.Config, candidate)...); err != nil {
		return err
	}
	encoded, err := toml.Marshal(candidate)
	if err != nil {
		return fmt.Errorf("encode TOML: %w", err)
	}
	original, err := os.ReadFile(manager.path)
	if err != nil {
		return fmt.Errorf("read current configuration: %w", err)
	}
	info, err := os.Stat(manager.path)
	if err != nil {
		return fmt.Errorf("stat current configuration: %w", err)
	}
	if err := replaceConfigurationFile(manager.path, encoded, info.Mode().Perm()); err != nil {
		return err
	}
	if err := manager.apply(ctx, active.Config, candidate); err != nil {
		rollbackErr := replaceConfigurationFile(manager.path, original, info.Mode().Perm())
		if rollbackErr != nil {
			return fmt.Errorf("apply configuration: %w (restore configuration: %v)", err, rollbackErr)
		}
		return fmt.Errorf("apply configuration: %w", err)
	}
	revision := manager.revision.Add(1)
	manager.current.Store(&Snapshot{Config: candidate, Revision: revision, LoadedAt: time.Now()})
	manager.announceChange()
	return nil
}

// cloneConfig returns a copy of source that shares no slice, map or pointer
// with it, so an Update callback can change the candidate freely. It walks
// the value by reflection rather than listing fields: the hand-kept list it
// replaced missed DHCP scopes and alert watches, and every new slice field
// was one more chance to forget.
func cloneConfig(source Config) Config {
	return deepCopy(reflect.ValueOf(source)).Interface().(Config)
}

// deepCopy copies value, recursing into every exported field, element and
// entry. A nil slice, map or pointer stays nil and an empty one stays empty,
// because callers tell the two apart. Unexported fields (time.Time's, for
// example) are copied as they are.
func deepCopy(value reflect.Value) reflect.Value {
	switch value.Kind() {
	case reflect.Slice:
		if value.IsNil() {
			return value
		}
		copied := reflect.MakeSlice(value.Type(), value.Len(), value.Len())
		for index := range value.Len() {
			copied.Index(index).Set(deepCopy(value.Index(index)))
		}
		return copied
	case reflect.Array:
		copied := reflect.New(value.Type()).Elem()
		for index := range value.Len() {
			copied.Index(index).Set(deepCopy(value.Index(index)))
		}
		return copied
	case reflect.Map:
		if value.IsNil() {
			return value
		}
		copied := reflect.MakeMapWithSize(value.Type(), value.Len())
		for iterator := value.MapRange(); iterator.Next(); {
			copied.SetMapIndex(iterator.Key(), deepCopy(iterator.Value()))
		}
		return copied
	case reflect.Pointer:
		if value.IsNil() {
			return value
		}
		copied := reflect.New(value.Type().Elem())
		copied.Elem().Set(deepCopy(value.Elem()))
		return copied
	case reflect.Interface:
		if value.IsNil() {
			return value
		}
		copied := reflect.New(value.Type()).Elem()
		copied.Set(deepCopy(value.Elem()))
		return copied
	case reflect.Struct:
		copied := reflect.New(value.Type()).Elem()
		copied.Set(value)
		for index := range value.NumField() {
			if field := copied.Field(index); field.CanSet() {
				field.Set(deepCopy(value.Field(index)))
			}
		}
		return copied
	default:
		return value
	}
}

func replaceConfigurationFile(path string, contents []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".sable-configuration-*.toml")
	if err != nil {
		return fmt.Errorf("create temporary configuration: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(mode); err != nil {
		temporary.Close()
		return fmt.Errorf("set temporary configuration permissions: %w", err)
	}
	if _, err := temporary.Write(contents); err != nil {
		temporary.Close()
		return fmt.Errorf("write temporary configuration: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("sync temporary configuration: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary configuration: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace configuration: %w", err)
	}
	return nil
}

type ApplyFunc func(context.Context, Config, Config) error

type Manager struct {
	path     string
	apply    ApplyFunc
	current  atomic.Pointer[Snapshot]
	revision atomic.Uint64
	mu       sync.Mutex
	// changed is closed and replaced each time a new configuration takes
	// effect. It has its own lock so a waiter never queues behind an apply.
	changedMu sync.Mutex
	changed   chan struct{}
}

func NewManager(path string, initial Config, apply ApplyFunc) *Manager {
	manager := &Manager{path: path, apply: apply, changed: make(chan struct{})}
	manager.revision.Store(1)
	manager.current.Store(&Snapshot{Config: initial, Revision: 1, LoadedAt: time.Now()})
	return manager
}

func (manager *Manager) Current() Snapshot {
	return *manager.current.Load()
}

// Changed returns a channel that is closed once the next configuration takes
// effect, whether it was saved here or replicated from the cluster primary.
// Current already returns the new configuration when it closes. Call Changed
// again afterwards to wait for the change after that.
func (manager *Manager) Changed() <-chan struct{} {
	manager.changedMu.Lock()
	defer manager.changedMu.Unlock()
	return manager.changed
}

func (manager *Manager) announceChange() {
	manager.changedMu.Lock()
	defer manager.changedMu.Unlock()
	close(manager.changed)
	manager.changed = make(chan struct{})
}

func (manager *Manager) BaseDirectory() string { return filepath.Dir(manager.path) }

func (manager *Manager) Reload(ctx context.Context) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()

	candidate, err := Load(manager.path)
	if err != nil {
		return err
	}
	active := manager.current.Load()
	if err := manager.apply(ctx, active.Config, candidate); err != nil {
		return fmt.Errorf("apply configuration: %w", err)
	}
	revision := manager.revision.Add(1)
	manager.current.Store(&Snapshot{Config: candidate, Revision: revision, LoadedAt: time.Now()})
	manager.announceChange()
	return nil
}
