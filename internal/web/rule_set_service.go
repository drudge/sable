package web

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/insights/services"
)

// ruleSetService changes blocking rule sets and the default policy for every
// caller. A rule set's devices live on their [[clients]] entries, so a rename
// or delete changes those in the same transaction.
type ruleSetService struct{ server *Server }

func (server *Server) ruleSetService() ruleSetService { return ruleSetService{server} }

// Add adds a rule set with only a name. Its block lists, devices, and
// domains are set from its panel.
func (service ruleSetService) Add(ctx context.Context, who actor, name string) (string, error) {
	action, message := "blocking.rule_set.add", "Rule set "+name+" added"
	err := service.update(ctx, who, action, func(configuration *config.Config) error {
		return configuration.SaveRuleSet("", config.RuleSet{Name: name})
	})
	if err != nil {
		return "", err
	}
	service.server.policyService().finish(ctx, who, action, "", message)
	return message, nil
}

// Change changes one thing about the rule set called name from its panel,
// such as its name, whether it blocks, or its block lists, keeping the rest.
func (service ruleSetService) Change(ctx context.Context, who actor, name string, change func(*config.RuleSet), message string) error {
	action := "blocking.rule_set.update"
	err := service.update(ctx, who, action, func(configuration *config.Config) error {
		index := slices.IndexFunc(configuration.Blocking.RuleSets, func(set config.RuleSet) bool { return set.Name == name })
		if index < 0 {
			return refuse(http.StatusNotFound, "No rule set is called %s. It may have been deleted.", name)
		}
		set := configuration.Blocking.RuleSets[index]
		set.Lists = slices.Clone(set.Lists)
		change(&set)
		return configuration.SaveRuleSet(name, set)
	})
	if err != nil {
		return err
	}
	service.server.policyService().finish(ctx, who, action, "", message)
	return nil
}

// Delete removes a rule set; its devices go back to the default policy.
func (service ruleSetService) Delete(ctx context.Context, who actor, name string) (string, error) {
	action, message := "blocking.rule_set.delete", "Rule set "+name+" deleted"
	err := service.update(ctx, who, action, func(configuration *config.Config) error {
		return configuration.DeleteRuleSet(name)
	})
	if err != nil {
		return "", err
	}
	service.server.policyService().finish(ctx, who, action, "", message)
	return message, nil
}

// SetApps replaces the apps a rule set blocks and the ones it restricts.
// message says what changed.
func (service ruleSetService) SetApps(ctx context.Context, who actor, name string, apps, restricted []string, message string) error {
	action := "blocking.rule_set.apps"
	err := service.update(ctx, who, action, func(configuration *config.Config) error {
		index := slices.IndexFunc(configuration.Blocking.RuleSets, func(set config.RuleSet) bool { return set.Name == name })
		if index < 0 {
			return refuse(http.StatusNotFound, "There is no rule set called %s.", name)
		}
		for _, app := range slices.Concat(apps, restricted) {
			if _, found := services.Find(app); !found {
				return refuse(http.StatusUnprocessableEntity, "Sable doesn't know an app called %s.", app)
			}
		}
		sets := slices.Clone(configuration.Blocking.RuleSets)
		sets[index].Apps = slices.Compact(slices.Sorted(slices.Values(apps)))
		sets[index].RestrictedApps = slices.Compact(slices.Sorted(slices.Values(restricted)))
		configuration.Blocking.RuleSets = sets
		return nil
	})
	if err != nil {
		return err
	}
	service.server.policyService().finish(ctx, who, action, "", message)
	return nil
}

// SetDefaultLists picks the block lists for devices without a rule set. No
// lists means every list.
func (service ruleSetService) SetDefaultLists(ctx context.Context, who actor, lists []string) (string, error) {
	action, message := "blocking.default_lists.update", "All your block lists apply to devices without a rule set"
	if len(lists) > 0 {
		message = "Block lists for devices without a rule set saved"
	}
	err := service.update(ctx, who, action, func(configuration *config.Config) error {
		configuration.Blocking.DefaultLists = slices.Clone(lists)
		return nil
	})
	if err != nil {
		return "", err
	}
	service.server.policyService().finish(ctx, who, action, "", message)
	return message, nil
}

// Assign puts a device in a rule set, or takes it out of the one it has with
// an empty name. label names the device in the message. addresses are the
// device's own addresses when it is known by hardware address; see
// config.SetClientRuleSet.
func (service ruleSetService) Assign(ctx context.Context, who actor, device config.Client, addresses []string, label string) (string, error) {
	action, message := "blocking.rule_set.assign", label+" uses the "+device.RuleSet+" rule set"
	if device.RuleSet == "" {
		action, message = "blocking.rule_set.unassign", label+" no longer has a rule set of its own"
	}
	err := service.update(ctx, who, action, func(configuration *config.Config) error {
		if device.RuleSet != "" && !slices.ContainsFunc(configuration.Blocking.RuleSets, func(set config.RuleSet) bool { return set.Name == device.RuleSet }) {
			return refuse(http.StatusUnprocessableEntity, "There is no rule set called %s.", device.RuleSet)
		}
		var err error
		configuration.Clients, err = config.SetClientRuleSet(configuration.Clients, device, addresses...)
		return err
	})
	if err != nil {
		return "", err
	}
	service.server.policyService().finish(ctx, who, action, "", message)
	return message, nil
}

func (service ruleSetService) update(ctx context.Context, who actor, action string, change func(*config.Config) error) error {
	if err := service.server.policyService().ready(who); err != nil {
		return err
	}
	editor, ok := service.server.config.(settingsEditor)
	if !ok {
		return refuse(http.StatusNotImplemented, "this configuration source is read-only")
	}
	err := editor.Update(ctx, change)
	if err != nil {
		service.server.logger.Warn("blocking operation failed", append(service.server.policyService().logAttributes(who, action), "error", err)...)
	}
	return err
}

// SaveSchedule adds a schedule to the rule set called name, or replaces its
// schedule called original.
func (service ruleSetService) SaveSchedule(ctx context.Context, who actor, name, original string, schedule config.Schedule) (string, error) {
	action, message := "blocking.rule_set.schedule.add", name+" has a "+schedule.Name+" schedule"
	if original != "" {
		action, message = "blocking.rule_set.schedule.update", name+"'s "+schedule.Name+" schedule saved"
	}
	err := service.update(ctx, who, action, func(configuration *config.Config) error {
		if err := configuration.SaveSchedule(name, original, schedule); err != nil {
			return refuse(http.StatusUnprocessableEntity, "%s", sentence(err.Error()))
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	service.server.policyService().finish(ctx, who, action, "", message)
	return message, nil
}

// DeleteSchedule removes the schedule called schedule from the rule set
// called name.
func (service ruleSetService) DeleteSchedule(ctx context.Context, who actor, name, schedule string) (string, error) {
	action, message := "blocking.rule_set.schedule.delete", name+"'s "+schedule+" schedule deleted"
	err := service.update(ctx, who, action, func(configuration *config.Config) error {
		if err := configuration.DeleteSchedule(name, schedule); err != nil {
			return refuse(http.StatusNotFound, "%s", sentence(err.Error()))
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	service.server.policyService().finish(ctx, who, action, "", message)
	return message, nil
}

// OverrideSchedule skips, delays, ends or resumes the schedule called
// schedule in the rule set called name, as of now, and says when it is off
// until: zero once resumed. The console's row buttons and MCP's
// override_schedule both use it.
func (service ruleSetService) OverrideSchedule(ctx context.Context, who actor, name, schedule, action string, now time.Time) (string, error) {
	until, kind, err := service.scheduleOffUntil(name, schedule, action, now)
	if err != nil {
		return "", err
	}
	message := name + "'s " + schedule + " schedule " + map[string]string{
		scheduleSkip: "skipped", scheduleDelay: "delayed 30 minutes", scheduleEnd: "ended early", scheduleResume: "resumed",
	}[action]
	action = "blocking.rule_set.schedule." + action
	err = service.update(ctx, who, action, func(configuration *config.Config) error {
		if err := configuration.SetScheduleOff(name, schedule, until, kind, now); err != nil {
			return refuse(http.StatusNotFound, "%s", sentence(err.Error()))
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	service.server.policyService().finish(ctx, who, action, "", message)
	return message, nil
}

// What a schedule's row can do to it.
const (
	scheduleSkip   = "skip"
	scheduleDelay  = "delay"
	scheduleEnd    = "end"
	scheduleResume = "resume"
)

// scheduleDelayStep is how much Delay 30 Minutes moves a schedule.
const scheduleDelayStep = 30 * time.Minute

// scheduleOffUntil works out how long action keeps a schedule off and what
// state that leaves it in: to the end of the window it is in or starts next
// for Skip and End Now, 30 minutes past now or the next start for Delay, and
// no longer for Resume. End Now outside a window has nothing to end, so it
// skips the next one, as Skip would.
func (service ruleSetService) scheduleOffUntil(name, scheduleName, action string, now time.Time) (time.Time, config.ScheduleState, error) {
	set, found := service.server.ruleSet(name)
	if !found {
		return time.Time{}, "", refuse(http.StatusNotFound, "There is no rule set called %s.", name)
	}
	index := slices.IndexFunc(set.Schedules, func(existing config.Schedule) bool { return existing.Name == scheduleName })
	if index < 0 {
		return time.Time{}, "", refuse(http.StatusNotFound, "%s has no schedule called %s. It may have been deleted.", name, scheduleName)
	}
	window, err := set.Schedules[index].Window()
	if err != nil {
		return time.Time{}, "", refuse(http.StatusConflict, "%s's %s schedule has a time zone Sable doesn't know.", name, scheduleName)
	}
	on, _, _ := window.At(now)
	start, end := window.Next(now)
	// End Now ends the window it is in, even while another override already
	// keeps it off, as long as it keeps no more than the rest of that window
	// off.
	bare := window
	bare.OffUntil = time.Time{}
	inWindow, _, windowEnd := bare.At(now)
	if start.IsZero() && action != scheduleResume {
		return time.Time{}, "", refuse(http.StatusConflict, "%s's %s schedule has no days to skip or delay.", name, scheduleName)
	}
	switch action {
	case scheduleEnd:
		if inWindow && end.Equal(windowEnd) {
			return end, config.ScheduleEnded, nil
		}
		return end, config.ScheduleSkipped, nil
	case scheduleSkip:
		return end, config.ScheduleSkipped, nil
	case scheduleDelay:
		if on {
			return now.Add(scheduleDelayStep), config.ScheduleDelayed, nil
		}
		return start.Add(scheduleDelayStep), config.ScheduleDelayed, nil
	case scheduleResume:
		return time.Time{}, "", nil
	default:
		return time.Time{}, "", refuse(http.StatusBadRequest, "Sable doesn't know how to %s a schedule.", action)
	}
}
