package main

import (
	"encoding/json"
	"github.com/emmansun/gmsm/observer"
	"github.com/emmansun/gmsm/sm9"
)

type nativeTrace struct {
	steps          []observer.Step
	chars, omitted int
}

func (t *nativeTrace) collect(step observer.Step) {
	if len(t.steps) >= 512 || t.chars >= 2*1024*1024 {
		t.omitted++
		return
	}
	raw, err := json.Marshal(step)
	if err != nil || t.chars+len(raw) > 2*1024*1024 {
		t.omitted++
		return
	}
	t.chars += len(raw)
	step.Values = append([]observer.Value(nil), step.Values...)
	t.steps = append(t.steps, step)
}
func handle(req request) (map[string]any, error) {
	var trace *nativeTrace
	if req.LearningTrace {
		trace = &nativeTrace{}
		req.observer = trace.collect
	}
	result, err := handleObserved(req)
	// No secret candidates from failed authentication/decryption leave the engine.
	if err == nil && trace != nil {
		result["learningSteps"] = trace.steps
		result["learningOmitted"] = trace.omitted
	}
	return result, err
}
func observedUnmarshalSignMasterPrivateKeyASN1(b []byte, o observer.Observer) (*sm9.SignMasterPrivateKey, error) {
	p, e := sm9.UnmarshalSignMasterPrivateKeyASN1(b)
	if e != nil {
		return nil, e
	}
	return p.WithObserver(o), nil
}
func observedUnmarshalEncryptMasterPrivateKeyASN1(b []byte, o observer.Observer) (*sm9.EncryptMasterPrivateKey, error) {
	p, e := sm9.UnmarshalEncryptMasterPrivateKeyASN1(b)
	if e != nil {
		return nil, e
	}
	return p.WithObserver(o), nil
}
func observedUnmarshalSignMasterPublicKeyASN1(b []byte, o observer.Observer) (*sm9.SignMasterPublicKey, error) {
	p, e := unmarshalSM9SignMasterPublicCompatible(b)
	if e != nil {
		return nil, e
	}
	return p.WithObserver(o), nil
}
func observedUnmarshalEncryptMasterPublicKeyASN1(b []byte, o observer.Observer) (*sm9.EncryptMasterPublicKey, error) {
	p, e := sm9.UnmarshalEncryptMasterPublicKeyASN1(b)
	if e != nil {
		return nil, e
	}
	return p.WithObserver(o), nil
}
func observedUnmarshalSignPrivateKeyASN1(b []byte, o observer.Observer) (*sm9.SignPrivateKey, error) {
	p, e := sm9.UnmarshalSignPrivateKeyASN1(b)
	if e != nil {
		return nil, e
	}
	return p.WithObserver(o), nil
}
func observedUnmarshalEncryptPrivateKeyASN1(b []byte, o observer.Observer) (*sm9.EncryptPrivateKey, error) {
	p, e := sm9.UnmarshalEncryptPrivateKeyASN1(b)
	if e != nil {
		return nil, e
	}
	return p.WithObserver(o), nil
}
