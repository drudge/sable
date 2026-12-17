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
