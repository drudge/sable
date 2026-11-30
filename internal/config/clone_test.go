package config

import (
	"reflect"
	"testing"
)

// fillEveryReference gives every exported slice, map and pointer in value one
// element, so a clone that shares any of them is caught.
func fillEveryReference(value reflect.Value, depth int) {
	if depth > 10 {
		return
	}
	switch value.Kind() {
	case reflect.Struct:
		for index := range value.NumField() {
			if field := value.Field(index); field.CanSet() {
				fillEveryReference(field, depth+1)
			}
		}
	case reflect.Slice:
		filled := reflect.MakeSlice(value.Type(), 1, 1)
		fillEveryReference(filled.Index(0), depth+1)
		value.Set(filled)
	case reflect.Map:
		filled := reflect.MakeMap(value.Type())
		key := reflect.New(value.Type().Key()).Elem()
		element := reflect.New(value.Type().Elem()).Elem()
		fillEveryReference(element, depth+1)
		filled.SetMapIndex(key, element)
		value.Set(filled)
	case reflect.Pointer:
		filled := reflect.New(value.Type().Elem())
		fillEveryReference(filled.Elem(), depth+1)
		value.Set(filled)
	case reflect.String:
		value.SetString("x")
	}
}

// sharedReference names the first slice, map or pointer that original and
// cloned share, or "" when they share none.
func sharedReference(original, cloned reflect.Value, path string) string {
	switch original.Kind() {
	case reflect.Struct:
		for index := range original.NumField() {
			if !original.Type().Field(index).IsExported() {
				continue
			}
			if shared := sharedReference(original.Field(index), cloned.Field(index), path+"."+original.Type().Field(index).Name); shared != "" {
				return shared
			}
		}
	case reflect.Slice:
		if original.Len() > 0 && original.Pointer() == cloned.Pointer() {
			return path
		}
		for index := range original.Len() {
			if shared := sharedReference(original.Index(index), cloned.Index(index), path+"[]"); shared != "" {
				return shared
			}
		}
	case reflect.Map:
		if original.Len() > 0 && original.Pointer() == cloned.Pointer() {
			return path
		}
		for iterator := original.MapRange(); iterator.Next(); {
			if shared := sharedReference(iterator.Value(), cloned.MapIndex(iterator.Key()), path+"{}"); shared != "" {
				return shared
			}
		}
	case reflect.Pointer:
		if !original.IsNil() {
			if original.Pointer() == cloned.Pointer() {
				return path
			}
			return sharedReference(original.Elem(), cloned.Elem(), path)
		}
	}
	return ""
}

// The hand-kept clone missed DHCP scopes and alert watches, so an Update
// callback could change the live configuration. Every reference in a fully
// populated Config must come back unshared, including fields added later.
func TestCloneConfigSharesNothing(t *testing.T) {
	var source Config
	fillEveryReference(reflect.ValueOf(&source).Elem(), 0)
	cloned := cloneConfig(source)
	if shared := sharedReference(reflect.ValueOf(source), reflect.ValueOf(cloned), "Config"); shared != "" {
		t.Fatalf("clone shares %s with the original", shared)
	}
	if !reflect.DeepEqual(source, cloned) {
		t.Fatal("clone differs from the original")
	}
}

func TestCloneConfigKeepsNilAndEmptyApart(t *testing.T) {
	source := Defaults()
	source.Alerts.Destinations = nil
	source.Clients = []Client{}
	cloned := cloneConfig(source)
	if cloned.Alerts.Destinations != nil {
		t.Fatal("nil slice came back non-nil")
	}
	if cloned.Clients == nil {
		t.Fatal("empty slice came back nil")
	}
}
