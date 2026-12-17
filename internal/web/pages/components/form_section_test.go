package components

import "testing"

func TestFormSectionHeadingRendersTitleAndDescription(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, title, description, want string
	}{
		{name: "with description", title: "Boot Files", description: "Which file each client gets.", want: `<div class="form-section-heading"><h3>Boot Files</h3><p>Which file each client gets.</p></div>`},
		{name: "title only", title: "Boot Server", want: `<div class="form-section-heading"><h3>Boot Server</h3></div>`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := renderWithChildren(t, FormSectionHeading(test.title, test.description), ""); got != test.want {
				t.Errorf("FormSectionHeading = %s, want %s", got, test.want)
			}
		})
	}
}

func TestFormSectionNamesItsGroup(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, description, want string
	}{
		{name: "with description", description: "Which file each client gets.", want: `<div class="form-section" role="group" aria-labelledby="boot-title" aria-describedby="boot-description"><div class="form-section-heading"><h3 id="boot-title">Boot Files</h3><p id="boot-description">Which file each client gets.</p></div><input></div>`},
		{name: "title only", want: `<div class="form-section" role="group" aria-labelledby="boot-title"><div class="form-section-heading"><h3 id="boot-title">Boot Files</h3></div><input></div>`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := renderWithChildren(t, FormSection("boot", "Boot Files", test.description), "<input>"); got != test.want {
				t.Errorf("FormSection = %s, want %s", got, test.want)
			}
		})
	}
}
