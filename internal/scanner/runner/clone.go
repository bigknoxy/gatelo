package runner

import (
	"reflect"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/sarif"
)

// cloneFindings recursively copies reference-typed fields so a validator
// cannot mutate the findings returned by the runner.
func cloneFindings(findings []model.Finding) []model.Finding {
	if findings == nil {
		return nil
	}
	return cloneValue(reflect.ValueOf(findings)).Interface().([]model.Finding)
}

func cloneNotifications(notes []sarif.Notification) []sarif.Notification {
	if notes == nil {
		return nil
	}
	return cloneValue(reflect.ValueOf(notes)).Interface().([]sarif.Notification)
}

func cloneValue(value reflect.Value) reflect.Value {
	switch value.Kind() {
	case reflect.Interface:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		cloned := reflect.New(value.Type()).Elem()
		cloned.Set(cloneValue(value.Elem()))
		return cloned
	case reflect.Pointer:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		cloned := reflect.New(value.Type().Elem())
		cloned.Elem().Set(cloneValue(value.Elem()))
		return cloned
	case reflect.Slice:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		cloned := reflect.MakeSlice(value.Type(), value.Len(), value.Len())
		for i := 0; i < value.Len(); i++ {
			cloned.Index(i).Set(cloneValue(value.Index(i)))
		}
		return cloned
	case reflect.Map:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		cloned := reflect.MakeMapWithSize(value.Type(), value.Len())
		iter := value.MapRange()
		for iter.Next() {
			cloned.SetMapIndex(cloneValue(iter.Key()), cloneValue(iter.Value()))
		}
		return cloned
	case reflect.Array:
		cloned := reflect.New(value.Type()).Elem()
		for i := 0; i < value.Len(); i++ {
			cloned.Index(i).Set(cloneValue(value.Index(i)))
		}
		return cloned
	case reflect.Struct:
		cloned := reflect.New(value.Type()).Elem()
		cloned.Set(value)
		for i := 0; i < value.NumField(); i++ {
			if value.Type().Field(i).IsExported() {
				cloned.Field(i).Set(cloneValue(value.Field(i)))
			}
		}
		return cloned
	default:
		return value
	}
}
