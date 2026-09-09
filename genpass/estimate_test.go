package genpass

import "testing"

func TestEstimatePassword(t *testing.T) {
	tests := []struct {
		name     string
		password string
		want     Strength
	}{
		{"empty", "", Poor},
		{"repeated character", "aaaaaaaaaaaaaaaa", Poor},
		{"sequence", "abcdefghijklmnop", Poor},
		{"digit sequence", "12345678", Poor},
		{"single word", "password", Poor},
		{"two words", "correcthorse", Poor},
		{"four random words", "correct horse battery staple", Good},
		{"random 8", "kQ3$mZ9!", Weak},
		{"random 20", "kQ3$mZ9!vB7@xN2#pL5&", Excellent},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EstimatePassword(tt.password)
			if got.Strength != tt.want {
				t.Errorf("EstimatePassword(%q) = %v (%.1f bits), want %v", tt.password, got.Strength, got.Entropy, tt.want)
			}
		})
	}
}

// TestEstimateFindsStructure checks the point of the estimator: a password with
// an obvious pattern must score far below what its length and alphabet suggest.
func TestEstimateFindsStructure(t *testing.T) {
	structured := EstimatePassword("abcdefghijklmnopqrstuvwxyz")
	random := EstimatePassword("xkqjvbmzptrwnhdgfyslaeciuo")

	if structured.Entropy >= random.Entropy {
		t.Errorf("the alphabet (%.1f bits) scored at least as high as a shuffle of it (%.1f bits)",
			structured.Entropy, random.Entropy)
	}
}

func TestEstimateLength(t *testing.T) {
	if got := EstimatePassword("héllo wörld").Length; got != 11 {
		t.Errorf("Length = %d, want 11 characters, not bytes", got)
	}
}

func TestEstimateLog10(t *testing.T) {
	e := Estimate{Entropy: 10}
	if got := e.Log10(); got < 3.0 || got > 3.02 {
		t.Errorf("Log10() = %v, want about 3.01", got)
	}
}
