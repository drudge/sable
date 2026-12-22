(() => {
  const themeKey = "sable-theme";
  const sidebarKey = "sable-sidebar-collapsed";
  // Document titles read most specific first and end in the product name, the
  // same shape the server renders.
  const APP_NAME = "Sable";
  const TITLE_SEPARATOR = " \u00b7 ";
  const OVERVIEW_SCOPE_ALL = "all";
  const MINIMUM_UPDATE_CHECK_MS = 650;
  const UPDATE_COMPLETED_KEY = "sable-update-completed";
  const systemDark = () => window.matchMedia("(prefers-color-scheme: dark)").matches;
  const currentTheme = () => ["light", "dark"].includes(localStorage.getItem(themeKey)) ? localStorage.getItem(themeKey) : "system";

	// Book mode (bootstrap.js) with the sidebar open: the page has the right
	// page of an unfolded foldable, at phone size.
	const bookPageOpen = () => document.documentElement.classList.contains("book-pages") && !document.documentElement.classList.contains("sidebar-collapsed");

	document.addEventListener("DOMContentLoaded", () => {
	const liveStatSnapshots = new Map();
	const announce = (message) => {
	  const region = document.querySelector("[data-a11y-announcer]");
	  if (!region || !message) return;
	  region.textContent = "";
	  window.requestAnimationFrame(() => { region.textContent = message; });
	};
	const liveStatKey = (element) => {
	  if (element.dataset.statKey) return element.dataset.statKey;
	  const card = element.closest("[data-stat-label]");
	  if (!card) return "";
	  return `${card.dataset.statLabel}:${element.dataset.statNumber}`;
	};
	const captureLiveStats = (root) => {
	  const snapshot = new Map();
	  root.querySelectorAll("[data-stat-number], [data-stat-key]").forEach((element) => {
		const key = liveStatKey(element);
		if (key) snapshot.set(key, element.getAttribute("aria-label") || element.textContent.trim());
	  });
	  return snapshot;
	};
	const parseMorphNumber = (text) => {
	  const match = /^(-?)([\d,]+)(?:\.(\d+))?(%)?$/.exec(text.trim());
	  if (!match) return null;
	  const fraction = match[3] || "";
	  const value = Number(`${match[1]}${match[2].replaceAll(",", "")}${fraction ? `.${fraction}` : ""}`);
	  if (!Number.isFinite(value)) return null;
	  return { value, decimals: fraction.length, grouped: match[2].includes(","), suffix: match[4] || "" };
	};
	const formatMorphNumber = (value, shape) => {
	  const precision = 10 ** shape.decimals;
	  const normalized = Math.abs(value) < .5 / precision ? 0 : value;
	  let [integer, fraction] = normalized.toFixed(shape.decimals).split(".");
	  if (shape.grouped) {
		const sign = integer.startsWith("-") ? "-" : "";
		integer = sign + integer.replace("-", "").replace(/\B(?=(\d{3})+(?!\d))/g, ",");
	  }
	  return integer + (fraction === undefined ? "" : `.${fraction}`) + shape.suffix;
	};
	const morphTimeDigits = (element, previous, target) => {
	  const previousParts = previous.split(/(\d+)/);
	  const targetParts = target.split(/(\d+)/);
	  const sameFormat = previousParts.length === targetParts.length &&
		targetParts.every((part, index) => index % 2 || part === previousParts[index]);
	  const fragment = document.createDocumentFragment();
	  const animations = [];
	  element.setAttribute("aria-label", target);
	  targetParts.forEach((part, index) => {
		if (index % 2 === 0) {
		  fragment.append(document.createTextNode(part));
		  return;
		}
		const oldDigits = sameFormat ? previousParts[index].padStart(part.length, " ") : "";
		[...part].forEach((digit, digitIndex) => {
		  const oldDigit = oldDigits[oldDigits.length - part.length + digitIndex];
		  if (oldDigit === digit) {
			fragment.append(document.createTextNode(digit));
			return;
		  }
		  const cell = document.createElement("span");
		  cell.className = "time-morph-digit";
		  cell.setAttribute("aria-hidden", "true");
		  const incoming = document.createElement("span");
		  incoming.textContent = digit;
		  cell.append(incoming);
		  if (oldDigit?.trim()) {
			const outgoing = document.createElement("span");
			outgoing.textContent = oldDigit;
			cell.append(outgoing);
			animations.push([outgoing, [{ opacity: 1, filter: "blur(0px)" }, { opacity: 0, filter: "blur(3px)" }]]);
		  }
		  animations.push([incoming, [{ opacity: 0, filter: "blur(3px)" }, { opacity: 1, filter: "blur(0px)" }]]);
		  fragment.append(cell);
		});
	  });
	  element.replaceChildren(fragment);
	  Promise.all(animations.map(([digit, frames]) =>
		digit.animate(frames, { duration: 520, easing: "cubic-bezier(.2, .75, .25, 1)", fill: "forwards" }).finished
	  )).then(() => {
		element.textContent = target;
		element.removeAttribute("aria-label");
	  });
	};
	const morphLiveStat = (element, previous, target) => {
	  if (previous === target) return;
	  if (element.dataset.statKey) {
		morphTimeDigits(element, previous, target);
		return;
	  }
	  element.classList.add("is-morphing");
	  const from = parseMorphNumber(previous);
	  const to = parseMorphNumber(target);
	  if (!from || !to || from.suffix !== to.suffix) {
		element.addEventListener("animationend", () => element.classList.remove("is-morphing"), { once: true });
		return;
	  }
	  const shape = { ...to, grouped: from.grouped || to.grouped };
	  const startedAt = performance.now();
	  const duration = 520;
	  element.textContent = previous;
	  element.setAttribute("aria-label", target);
	  const update = (now) => {
		if (!element.isConnected) return;
		const progress = Math.min(1, (now - startedAt) / duration);
		const eased = 1 - ((1 - progress) ** 3);
		element.textContent = formatMorphNumber(from.value + ((to.value - from.value) * eased), shape);
		if (progress < 1) {
		  window.requestAnimationFrame(update);
		  return;
		}
		element.textContent = target;
		element.classList.remove("is-morphing");
		element.removeAttribute("aria-label");
	  };
	  window.requestAnimationFrame(update);
	};
	const animateLiveStats = (root, snapshot) => {
	  if (!root.isConnected || window.matchMedia("(prefers-reduced-motion: reduce)").matches || snapshot.size === 0) return;
	  root.querySelectorAll("[data-stat-number], [data-stat-key]").forEach((element) => {
		const previous = snapshot.get(liveStatKey(element));
		if (previous !== undefined) morphLiveStat(element, previous, element.textContent.trim());
	  });
	};

	const replicaLocalMutation = (path) => {
	  if (path === "/login" || path === "/logout" || path === "/ui/query" ||
		path === "/ui/administration/sessions/revoke") return true;
	  if (path === "/ui/updates/check" || path === "/ui/updates/command-check" ||
		path === "/ui/updates/install" || path === "/ui/updates/restart") return true;
	  if (path === "/ui/settings/updates" || path === "/ui/settings/forwarders/test") return true;
	  if (path.startsWith("/ui/cache/") || path.startsWith("/api/v1/cache/")) return true;
	  if (path.startsWith("/ui/certificates/")) return true;
	  if (path === "/ui/cluster/settings" || path === "/ui/cluster/leave" || path === "/ui/cluster/restart" || path === "/api/v1/cluster/membership") return true;
	  return path.endsWith("/promote") && (path.startsWith("/ui/cluster/nodes/") || path.startsWith("/api/v1/cluster/nodes/"));
	};
	const mutationPath = (element) => {
	  const value = element.getAttribute?.("hx-post") || element.getAttribute?.("hx-delete") ||
		(element.tagName === "FORM" && element.getAttribute("method")?.toLowerCase() === "post" ? element.getAttribute("action") || window.location.pathname : "");
	  if (!value) return "";
	  try { return new URL(value, window.location.origin).pathname; } catch { return value.split("?")[0]; }
	};
	const markReplicaPrimaryOnly = (element) => {
	  if (!element || element.dataset.replicaPrimaryOnly === "true") return;
	  element.dataset.replicaPrimaryOnly = "true";
	  element.setAttribute("aria-disabled", "true");
	  element.title = "This change must be made on the cluster primary.";
	  if ("disabled" in element) element.disabled = true;
	  // Only form controls honor `disabled`. A link styled as a button would
	  // otherwise look unavailable and still navigate, which is how a replica
	  // ended up opening a setup wizard it cannot save.
	  else if (element.tagName === "A") element.removeAttribute("href");
	};
	const setupReplicaReadOnly = (root) => {
	  if (document.body?.dataset.controlPlaneReadOnly !== "true" || !root) return;
	  const candidates = [];
	  if (root.matches?.('form[hx-post], form[hx-delete], form[method="post"], [hx-post], [hx-delete]')) candidates.push(root);
	  candidates.push(...(root.querySelectorAll?.('form[hx-post], form[hx-delete], form[method="post"], [hx-post], [hx-delete]') || []));
	  [...new Set(candidates)].forEach((candidate) => {
		const path = mutationPath(candidate);
		if (!path || replicaLocalMutation(path)) return;
		if (candidate.tagName === "FORM") {
		  candidate.dataset.replicaReadOnlyForm = "true";
		  candidate.querySelectorAll('button:not([type]), button[type="submit"], input[type="submit"], input[type="image"]').forEach(markReplicaPrimaryOnly);
		  candidate.querySelectorAll('input:not([type="hidden"]):not([type="button"]):not([type="reset"]), textarea, select').forEach(markReplicaPrimaryOnly);
		  if (candidate.id) {
			document.querySelectorAll(`[form="${CSS.escape(candidate.id)}"]`).forEach((control) => {
			  if (control.matches('input[type="hidden"], input[type="button"], input[type="reset"], button[type="button"], button[type="reset"]')) return;
			  markReplicaPrimaryOnly(control);
			});
		  }
		} else {
		  markReplicaPrimaryOnly(candidate);
		}
	  });
	  const mutationLaunchers = [];
	  if (root.matches?.("[data-replica-primary-action]")) mutationLaunchers.push(root);
	  mutationLaunchers.push(...(root.querySelectorAll?.("[data-replica-primary-action]") || []));
	  mutationLaunchers.forEach(markReplicaPrimaryOnly);
	};

	// A popover is a panel that opens from its triggers. The root holds them all
	// and carries data-open while the panel shows. Only one popover is open at a
	// time, except that one opened inside another (a styled select in the range
	// picker) leaves its ancestor open. A press outside the panel and triggers
	// closes it, and so does Escape when the popover asks for that. onOpen runs
	// once the panel shows, and onClose before it hides.
	const createPopover = (root, panel, triggers, {focusTarget = triggers[0], escape = false, onOpen, onClose} = {}) => {
	  const close = ({restoreFocus = false} = {}) => {
	    onClose?.();
	    panel.hidden = true;
	    triggers.forEach((trigger) => trigger.setAttribute("aria-expanded", "false"));
	    root.removeAttribute("data-open");
	    if (restoreFocus) (typeof focusTarget === "function" ? focusTarget() : focusTarget)?.focus();
	  };
	  const open = () => {
	    document.querySelectorAll('[data-open="true"]').forEach((other) => {
	      if (other !== root && !other.contains(root)) other.sableClosePopover?.();
	    });
	    panel.hidden = false;
	    triggers.forEach((trigger) => trigger.setAttribute("aria-expanded", "true"));
	    root.dataset.open = "true";
	    onOpen?.();
	  };
	  root.sableClosePopover = close;
	  root.sablePopoverParts = [panel, ...triggers];
	  root.sablePopoverEscape = escape;
	  return {open, close, toggle: () => (panel.hidden ? open() : close({restoreFocus: true}))};
	};
	document.addEventListener("pointerdown", (event) => {
	  document.querySelectorAll('[data-open="true"]').forEach((root) => {
	    const parts = root.sablePopoverParts || [root];
	    if (event.target instanceof Node && parts.some((part) => part.contains(event.target))) return;
	    root.sableClosePopover?.();
	  });
	});
	document.addEventListener("keydown", (event) => {
	  if (event.key !== "Escape" || event.defaultPrevented) return;
	  document.querySelectorAll('[data-open="true"]').forEach((root) => {
	    if (root.sablePopoverEscape) root.sableClosePopover?.({restoreFocus: true});
	  });
	});

	const setupResolverCombobox = (root) => {
	  if (!root || root.dataset.resolverReady === "true") return;
	  const trigger = root.querySelector("[data-resolver-trigger]");
	  const popover = root.querySelector("[data-resolver-popover]");
	  const search = root.querySelector("[data-resolver-search]");
	  const selectedValue = root.querySelector("[data-resolver-value]");
	  const selectedLabel = root.querySelector("[data-resolver-label]");
	  const empty = root.querySelector("[data-resolver-empty]");
	  const dialog = root.closest("form")?.querySelector("[data-custom-dialog]");
	  if (!trigger || !popover || !search || !selectedValue || !selectedLabel || !dialog) return;

	  const customName = root.querySelector("[data-custom-name]");
	  const customIP = root.querySelector("[data-custom-ip]");
	  const customOption = root.querySelector("[data-resolver-custom-option]");
	  const customOptionLabel = root.querySelector("[data-resolver-custom-label]");
	  const customEdit = root.querySelector("[data-resolver-custom-edit]");
	  const draftName = dialog.querySelector("[data-custom-name-draft]");
	  const draftIP = dialog.querySelector("[data-custom-ip-draft]");
	  const preview = dialog.querySelector("[data-custom-preview]");
	  const previewValue = dialog.querySelector("[data-custom-preview-value]");
	  const applyButton = dialog.querySelector("[data-custom-apply]");

	  const allOptions = () => [...root.querySelectorAll("[data-resolver-option]")];
	  const focusableRows = () => [...root.querySelectorAll("[data-resolver-option], [data-resolver-custom-edit]")]
		.filter((row) => !row.hidden && !row.closest("[data-resolver-group]")?.hidden);

	  root.dataset.resolverReady = "true";

	  const filterOptions = () => {
		const query = search.value.trim().toLowerCase();
		allOptions().forEach((option) => {
		  if (option === customOption && !customOptionLabel.textContent) {
			option.hidden = true;
			return;
		  }
		  option.hidden = !(option.dataset.search || option.textContent).toLowerCase().includes(query);
		});
		customEdit.hidden = !customEdit.dataset.search.includes(query);
		root.querySelectorAll("[data-resolver-group]").forEach((group) => {
		  group.hidden = ![...group.querySelectorAll("[data-resolver-option], [data-resolver-custom-edit]")]
			.some((row) => !row.hidden);
		});
		empty.hidden = root.querySelectorAll("[data-resolver-group]:not([hidden])").length > 0;
	  };

	  const {close: closePopover, toggle} = createPopover(root, popover, [trigger], {onOpen: () => {
		search.value = "";
		syncSearchClear(search);
		filterOptions();
		search.focus();
	  }});

	  const choose = (option) => {
		selectedValue.value = option.dataset.resolverOption;
		selectedLabel.textContent = option.dataset.resolverLabelValue;
		allOptions().forEach((candidate) => {
		  const active = candidate === option;
		  candidate.setAttribute("aria-selected", String(active));
		});
		closePopover({restoreFocus: true});
	  };

	  const customDisplay = () => {
		const name = draftName.value.trim();
		const ip = draftIP.value.trim();
		return name && ip ? `${name} (${ip})` : ip || name;
	  };

	  const updateCustomDraft = () => {
		const display = customDisplay();
		preview.hidden = !display;
		previewValue.textContent = display;
		applyButton.disabled = !display;
	  };

	  const openCustomDialog = () => {
		closePopover();
		draftName.value = customName.value;
		draftIP.value = customIP.value;
		updateCustomDraft();
		dialog.sableReturnFocus = customEdit;
		dialog.showModal();
		draftName.focus();
	  };

	  const applyCustom = () => {
		const display = customDisplay();
		if (!display) return;
		customName.value = draftName.value.trim();
		customIP.value = draftIP.value.trim();
		customOptionLabel.textContent = display;
		customOption.dataset.resolverLabelValue = display;
		customOption.dataset.search = `custom ${display}`;
		customOption.hidden = false;
		customEdit.querySelector("span").textContent = "Edit custom server...";
		choose(customOption);
		dialog.close();
	  };

	  trigger.addEventListener("click", toggle);
	  search.addEventListener("input", filterOptions);
	  search.addEventListener("keydown", (event) => {
		if (event.key === "ArrowDown") {
		  event.preventDefault();
		  focusableRows()[0]?.focus();
		} else if (event.key === "Escape") {
		  event.preventDefault();
		  closePopover({restoreFocus: true});
		}
	  });
	  root.addEventListener("keydown", (event) => {
		if (!event.target.matches("[data-resolver-option], [data-resolver-custom-edit]")) return;
		const rows = focusableRows();
		const current = rows.indexOf(event.target);
		if (event.key === "ArrowDown" || event.key === "ArrowUp") {
		  event.preventDefault();
		  const direction = event.key === "ArrowDown" ? 1 : -1;
		  rows[(current + direction + rows.length) % rows.length]?.focus();
		} else if (event.key === "Escape") {
		  closePopover({restoreFocus: true});
		}
	  });
	  allOptions().forEach((option) => option.addEventListener("click", () => choose(option)));
	  customEdit.addEventListener("click", openCustomDialog);
	  const handleDraftInput = () => updateCustomDraft();
	  const handleApply = () => applyCustom();
	  const handleDialogCancel = () => dialog.close();
	  const handleDialogKeydown = (event) => {
		if (event.key === "Enter" && event.target.matches("input")) {
		  event.preventDefault();
		  applyCustom();
		}
	  };
	  draftName.addEventListener("input", handleDraftInput);
	  draftIP.addEventListener("input", handleDraftInput);
	  applyButton.addEventListener("click", handleApply);
	  const cancelButtons = [...dialog.querySelectorAll("[data-custom-cancel]")];
	  cancelButtons.forEach((button) => button.addEventListener("click", handleDialogCancel));
	  dialog.addEventListener("keydown", handleDialogKeydown);
	  root.sableDispose = () => {
		closePopover();
		draftName.removeEventListener("input", handleDraftInput);
		draftIP.removeEventListener("input", handleDraftInput);
		applyButton.removeEventListener("click", handleApply);
		cancelButtons.forEach((button) => button.removeEventListener("click", handleDialogCancel));
		dialog.removeEventListener("keydown", handleDialogKeydown);
		if (dialog.sableReturnFocus === customEdit) dialog.sableReturnFocus = null;
		root.sableClosePopover = null;
		root.sableDispose = null;
	  };
	};

	document.querySelectorAll("[data-resolver-combobox]").forEach(setupResolverCombobox);

	const positionAnchoredPopover = (root, trigger, popover) => {
	  const triggerRect = trigger.getBoundingClientRect();
	  let boundary = {top: 0, bottom: window.innerHeight};
	  for (let parent = root.parentElement; parent && parent !== document.body; parent = parent.parentElement) {
		const style = window.getComputedStyle(parent);
		if (![style.overflow, style.overflowY].some((value) => ["auto", "clip", "hidden", "scroll"].includes(value))) continue;
		const parentRect = parent.getBoundingClientRect();
		boundary = {top: Math.max(0, parentRect.top), bottom: Math.min(window.innerHeight, parentRect.bottom)};
		break;
	  }
	  const availableBelow = boundary.bottom - triggerRect.bottom;
	  const availableAbove = triggerRect.top - boundary.top;
	  const preferredHeight = Math.min(popover.scrollHeight, window.innerHeight * .45);
	  root.dataset.side = availableBelow < preferredHeight && availableAbove > availableBelow ? "top" : "bottom";
	};
	const positionFloatingPopover = (root, trigger, popover, preferredWidth) => {
	  const triggerRect = trigger.getBoundingClientRect();
	  const viewport = window.visualViewport;
	  const viewportTop = viewport?.offsetTop || 0;
	  const viewportLeft = viewport?.offsetLeft || 0;
	  const viewportWidth = viewport?.width || document.documentElement.clientWidth;
	  const viewportHeight = viewport?.height || window.innerHeight;
	  const viewportRight = viewportLeft + viewportWidth;
	  const viewportBottom = viewportTop + viewportHeight;
	  const inset = 8;
	  const gap = 6;
	  const availableBelow = viewportBottom - inset - triggerRect.bottom - gap;
	  const availableAbove = triggerRect.top - viewportTop - inset - gap;
	  const preferredHeight = Math.min(popover.scrollHeight, viewportHeight * .45, 288);
	  const side = availableBelow < preferredHeight && availableAbove > availableBelow ? "top" : "bottom";
	  const availableHeight = side === "top" ? availableAbove : availableBelow;
	  const width = Math.min(preferredWidth || triggerRect.width, viewportWidth - inset * 2);

	  root.dataset.side = side;
	  popover.style.width = `${Math.max(0, width)}px`;
	  popover.style.maxHeight = `${Math.max(0, Math.min(preferredHeight, availableHeight))}px`;
	  const height = popover.getBoundingClientRect().height;
	  const left = Math.min(Math.max(triggerRect.right - width, viewportLeft + inset), viewportRight - inset - width);
	  const top = side === "top" ? triggerRect.top - gap - height : triggerRect.bottom + gap;
	  popover.style.left = `${left}px`;
	  popover.style.top = `${top}px`;
	};

	let styledSelectSequence = 0;
	const setupStyledSelect = (select) => {
	  if (!select || select.dataset.styledSelectReady === "true") return;
	  select.dataset.styledSelectReady = "true";

	  // A select can give its choices icons: a template beside it for each
	  // choice's value holds the icon, which the list and the trigger show
	  // before the choice's label.
	  const optionIcons = new Map([...(select.parentElement?.querySelectorAll(":scope > template[data-option-icon]") ?? [])]
		.map((template) => [template.dataset.optionIcon, template]));
	  const optionIcon = (value) => {
		const template = optionIcons.get(value);
		if (!template) return null;
		const icon = document.createElement("span");
		icon.className = "styled-select-icon";
		icon.setAttribute("aria-hidden", "true");
		icon.append(template.content.cloneNode(true));
		return icon;
	  };

	  const root = document.createElement("div");
	  root.className = "styled-select";
	  select.classList.forEach((className) => root.classList.add(className));
	  select.before(root);
	  root.append(select);
	  select.classList.add("styled-select-native");
	  select.hidden = true;
	  select.tabIndex = -1;
	  select.setAttribute("aria-hidden", "true");

	  const listID = `styled-select-list-${++styledSelectSequence}`;
	  const trigger = document.createElement("button");
	  trigger.type = "button";
	  trigger.className = "styled-select-trigger";
	  trigger.setAttribute("role", "combobox");
	  trigger.setAttribute("aria-haspopup", "listbox");
	  trigger.setAttribute("aria-expanded", "false");
	  trigger.setAttribute("aria-controls", listID);
	  trigger.disabled = select.disabled;

	  const fieldLabel = select.closest("label")?.querySelector("span");
	  trigger.setAttribute("aria-label", fieldLabel?.textContent?.trim() || select.getAttribute("aria-label") || select.name || "Choose an option");
	  const selectHelp = select.getAttribute("aria-describedby");
	  if (selectHelp) trigger.setAttribute("aria-describedby", selectHelp);
	  const selectedLabel = document.createElement("span");
	  selectedLabel.className = "styled-select-value";
	  const chevron = document.createElement("span");
	  chevron.className = "styled-select-chevron";
	  chevron.setAttribute("aria-hidden", "true");
	  trigger.append(selectedLabel, chevron);

	  const popover = document.createElement("div");
	  popover.id = listID;
	  popover.className = "styled-select-popover";
	  popover.setAttribute("popover", "manual");
	  popover.setAttribute("role", "listbox");
	  popover.hidden = true;
	  root.append(trigger, popover);

	  const optionButtons = [...select.options].map((option) => {
		const button = document.createElement("button");
		button.type = "button";
		button.className = "styled-select-option";
		button.dataset.value = option.value;
		button.textContent = option.textContent.trim();
		const icon = optionIcon(option.value);
		if (icon) button.prepend(icon);
		button.classList.toggle("placeholder", option.hasAttribute("data-placeholder"));
		button.disabled = option.disabled;
		button.tabIndex = -1;
		button.setAttribute("role", "option");
		popover.append(button);
		return button;
	  });

	  const repositionPopover = () => {
		if (!popover.hidden) positionFloatingPopover(root, trigger, popover);
	  };
	  const stopPositioning = () => {
		document.removeEventListener("scroll", repositionPopover, true);
		window.removeEventListener("resize", repositionPopover);
		window.visualViewport?.removeEventListener("resize", repositionPopover);
		window.visualViewport?.removeEventListener("scroll", repositionPopover);
	  };
	  const selectedButton = () => optionButtons.find((button) => button.dataset.value === select.value && !button.disabled);
	  const focusOption = (button) => {
		if (!button) return;
		button.focus();
		button.scrollIntoView({block: "nearest"});
	  };
	  let openDirection = 1;
	  const {open, close: closePopover} = createPopover(root, popover, [trigger], {
		onOpen: () => {
		  if (typeof popover.showPopover === "function" && !popover.matches(":popover-open")) popover.showPopover();
		  positionFloatingPopover(root, trigger, popover);
		  document.addEventListener("scroll", repositionPopover, true);
		  window.addEventListener("resize", repositionPopover);
		  window.visualViewport?.addEventListener("resize", repositionPopover);
		  window.visualViewport?.addEventListener("scroll", repositionPopover);
		  const available = optionButtons.filter((button) => !button.disabled);
		  focusOption(selectedButton() || available[openDirection < 0 ? available.length - 1 : 0]);
		},
		onClose: () => {
		  if (typeof popover.hidePopover === "function" && popover.matches(":popover-open")) popover.hidePopover();
		  stopPositioning();
		},
	  });
	  const openPopover = (direction = 1) => {
		if (trigger.disabled) return;
		openDirection = direction;
		open();
	  };
	  const syncSelection = () => {
		const selected = select.selectedOptions[0];
		selectedLabel.textContent = selected?.textContent?.trim() || "Choose an option";
		trigger.querySelector(":scope > .styled-select-icon")?.remove();
		const icon = selected && optionIcon(selected.value);
		if (icon) trigger.prepend(icon);
		trigger.classList.toggle("placeholder", selected?.hasAttribute("data-placeholder") === true);
		trigger.removeAttribute("aria-invalid");
		optionButtons.forEach((button) => button.setAttribute("aria-selected", String(button.dataset.value === select.value)));
	  };
	  const syncAvailability = () => {
		trigger.disabled = select.disabled;
		optionButtons.forEach((button, index) => { button.disabled = select.options[index]?.disabled ?? true; });
		if (trigger.disabled) closePopover();
		syncSelection();
	  };
	  select.sableSyncStyledSelect = syncAvailability;
	  const chooseOption = (button) => {
		if (!button || button.disabled) return;
		select.value = button.dataset.value;
		syncSelection();
		select.dispatchEvent(new Event("change", {bubbles: true}));
		closePopover({restoreFocus: true});
	  };
	  const moveFocus = (event, direction) => {
		const available = optionButtons.filter((button) => !button.disabled);
		const current = available.indexOf(document.activeElement);
		if (current < 0) return;
		event.preventDefault();
		focusOption(available[(current + direction + available.length) % available.length]);
	  };

	  trigger.addEventListener("click", () => {
		if (popover.hidden) openPopover(); else closePopover({restoreFocus: true});
	  });
	  trigger.addEventListener("keydown", (event) => {
		if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
		event.preventDefault();
		openPopover(event.key === "ArrowUp" ? -1 : 1);
	  });
	  popover.addEventListener("keydown", (event) => {
		if (event.key === "ArrowDown" || event.key === "ArrowUp") {
		  moveFocus(event, event.key === "ArrowDown" ? 1 : -1);
		} else if (event.key === "Home" || event.key === "End") {
		  event.preventDefault();
		  const available = optionButtons.filter((button) => !button.disabled);
		  focusOption(available[event.key === "Home" ? 0 : available.length - 1]);
		} else if (event.key === "Escape") {
		  event.preventDefault();
		  closePopover({restoreFocus: true});
		} else if (event.key === "Tab") {
		  closePopover();
		}
	  });
	  optionButtons.forEach((button) => button.addEventListener("click", () => chooseOption(button)));
	  select.addEventListener("change", syncSelection);
	  select.addEventListener("invalid", (event) => {
		event.preventDefault();
		trigger.setAttribute("aria-invalid", "true");
		trigger.focus();
	  });
	  const dialog = select.closest("dialog");
	  const closeDialog = () => closePopover();
	  dialog?.addEventListener("close", closeDialog);
	  const availabilityObserver = new MutationObserver(syncAvailability);
	  availabilityObserver.observe(select, {
		attributes: true,
		subtree: true,
		attributeFilter: ["disabled", "selected"],
	  });
	  root.sableDispose = () => {
		closePopover();
		availabilityObserver.disconnect();
		dialog?.removeEventListener("close", closeDialog);
		root.sableClosePopover = null;
		root.sableDispose = null;
	  };
	  syncAvailability();
	};

	let styledTimeSequence = 0;
	const uses24HourTime = () => document.cookie.split(";")
	  .some((entry) => entry.trim() === "sable_time_format=24");
	// A device picker narrows the devices it offers as a name or address is
	// typed. Choosing one shows its name and sends its value; anything typed
	// and not chosen is sent as typed. Focus stays in the field while the
	// arrow keys move through the list.
	const setupDevicePicker = (root) => {
	  if (root.dataset.devicePickerReady === "true") return;
	  root.dataset.devicePickerReady = "true";
	  const input = root.querySelector("[data-device-picker-input]");
	  const value = root.querySelector("[data-device-picker-value]");
	  const toggle = root.querySelector("[data-device-picker-toggle]");
	  const popover = root.querySelector(".device-picker-popover");
	  const empty = root.querySelector("[data-device-picker-empty]");
	  const options = [...popover.querySelectorAll('[role="option"]')];
	  let active = null;
	  const shown = () => options.filter((option) => !option.hidden);
	  const activate = (option) => {
		active?.setAttribute("aria-selected", "false");
		active = option || null;
		if (active) {
		  active.setAttribute("aria-selected", "true");
		  input.setAttribute("aria-activedescendant", active.id);
		  active.scrollIntoView({block: "nearest"});
		} else {
		  input.removeAttribute("aria-activedescendant");
		}
	  };
	  const filter = () => {
		const query = input.value.trim().toLowerCase();
		options.forEach((option) => { option.hidden = query !== "" && !option.dataset.search.includes(query); });
		empty.hidden = shown().length > 0;
		activate(null);
	  };
	  const reposition = () => {
		if (!popover.hidden) positionFloatingPopover(root, input, popover);
	  };
	  const {open, close} = createPopover(root, popover, [input, toggle], {
		focusTarget: input,
		onOpen: () => {
		  if (typeof popover.showPopover === "function" && !popover.matches(":popover-open")) popover.showPopover();
		  positionFloatingPopover(root, input, popover);
		  document.addEventListener("scroll", reposition, true);
		  window.addEventListener("resize", reposition);
		},
		onClose: () => {
		  if (typeof popover.hidePopover === "function" && popover.matches(":popover-open")) popover.hidePopover();
		  document.removeEventListener("scroll", reposition, true);
		  window.removeEventListener("resize", reposition);
		  activate(null);
		},
	  });
	  const choose = (option) => {
		input.value = option.dataset.label;
		value.value = option.dataset.value;
		close({restoreFocus: true});
	  };
	  input.addEventListener("input", () => {
		value.value = input.value.trim();
		filter();
		if (popover.hidden) open(); else reposition();
	  });
	  input.addEventListener("click", () => {
		if (popover.hidden) {
		  filter();
		  open();
		}
	  });
	  toggle.addEventListener("click", () => {
		if (!popover.hidden) {
		  close({restoreFocus: true});
		  return;
		}
		input.focus();
		filter();
		open();
	  });
	  input.addEventListener("keydown", (event) => {
		const list = shown();
		if (event.key === "ArrowDown" || event.key === "ArrowUp") {
		  event.preventDefault();
		  if (popover.hidden) {
			filter();
			open();
		  }
		  const step = event.key === "ArrowDown" ? 1 : -1;
		  const current = list.indexOf(active);
		  activate(list[current < 0 ? (step > 0 ? 0 : list.length - 1) : (current + step + list.length) % list.length]);
		} else if (event.key === "Enter" && !popover.hidden && active) {
		  event.preventDefault();
		  choose(active);
		} else if (event.key === "Escape" && !popover.hidden) {
		  event.preventDefault();
		  event.stopPropagation();
		  close();
		} else if (event.key === "Tab") {
		  close();
		}
	  });
	  // A press on an option keeps focus in the field, so the list stays put
	  // until the choice lands.
	  popover.addEventListener("pointerdown", (event) => event.preventDefault());
	  options.forEach((option) => option.addEventListener("click", () => choose(option)));
	  input.closest("form")?.addEventListener("reset", () => { value.value = ""; });
	  root.sableDispose = () => close();
	};

	const setupStyledTime = (input) => {
	  if (!input || input.dataset.styledTimeReady === "true") return;
	  input.dataset.styledTimeReady = "true";

	  const use24Hour = uses24HourTime();
	  const root = document.createElement("div");
	  root.className = "styled-time";
	  input.classList.forEach((className) => root.classList.add(className));
	  input.before(root);
	  root.append(input);
	  input.classList.add("styled-time-native");
	  input.hidden = true;
	  input.tabIndex = -1;
	  input.setAttribute("aria-hidden", "true");

	  const pickerID = `styled-time-picker-${++styledTimeSequence}`;
	  const fieldLabel = input.closest("label")?.querySelector("span");
	  const accessibleLabel = fieldLabel?.textContent?.trim() || input.getAttribute("aria-label") || input.name || "Time";
	  const trigger = document.createElement("div");
	  trigger.className = "styled-time-trigger";
	  const entry = document.createElement("input");
	  entry.type = "text";
	  entry.className = "styled-time-entry";
	  entry.autocomplete = "off";
	  entry.spellcheck = false;
	  entry.setAttribute("aria-label", accessibleLabel);
	  const timeHelp = input.getAttribute("aria-describedby");
	  if (timeHelp) entry.setAttribute("aria-describedby", timeHelp);
	  entry.setAttribute("aria-haspopup", "dialog");
	  entry.setAttribute("aria-expanded", "false");
	  entry.setAttribute("aria-controls", pickerID);
	  const toggle = document.createElement("button");
	  toggle.type = "button";
	  toggle.className = "styled-time-toggle";
	  toggle.setAttribute("aria-label", `Open ${accessibleLabel.toLowerCase()} picker`);
	  toggle.setAttribute("aria-haspopup", "dialog");
	  toggle.setAttribute("aria-expanded", "false");
	  toggle.setAttribute("aria-controls", pickerID);
	  const clock = document.createElement("span");
	  clock.className = "styled-time-clock";
	  clock.setAttribute("aria-hidden", "true");
	  toggle.append(clock);
	  trigger.append(entry, toggle);

	  const popover = document.createElement("div");
	  popover.id = pickerID;
	  popover.className = "styled-time-popover";
	  popover.setAttribute("role", "dialog");
	  popover.setAttribute("aria-label", `Choose ${accessibleLabel.toLowerCase()}`);
	  popover.hidden = true;
	  const columns = document.createElement("div");
	  columns.className = "styled-time-columns";
	  popover.append(columns);
	  // Keep the editable control first so an enclosing implicit label focuses it,
	  // while the original input remains in the form as the submitted value.
	  root.append(trigger, popover, input);

	  const pad = (value) => String(value).padStart(2, "0");
	  const readTime = () => {
		const match = /^(\d{2}):(\d{2})$/.exec(input.value);
		if (!match) return {hour: 0, minute: 0, empty: true};
		return {hour: Number(match[1]), minute: Number(match[2]), empty: false};
	  };
	  const formatTime = ({hour, minute, empty}) => {
		if (empty) return "Choose a time";
		if (use24Hour) return `${pad(hour)}:${pad(minute)}`;
		return `${pad(hour % 12 || 12)}:${pad(minute)} ${hour < 12 ? "AM" : "PM"}`;
	  };
	  const parseTimeEntry = (value) => {
		let normalized = value.trim().toUpperCase().replaceAll(".", "").replace(/\s+/g, " ");
		if (!normalized) return null;
		let period = "";
		const periodMatch = normalized.match(/\s*(AM|PM)$/);
		if (periodMatch) {
		  period = periodMatch[1];
		  normalized = normalized.slice(0, periodMatch.index).trim();
		}

		let hourText = "";
		let minuteText = "";
		const separated = normalized.match(/^(\d{1,2})(?::|\s)(\d{1,2})$/);
		const compact = normalized.match(/^(\d{3,4})$/);
		if (separated) {
		  [, hourText, minuteText] = separated;
		} else if (compact) {
		  hourText = compact[1].slice(0, -2);
		  minuteText = compact[1].slice(-2);
		} else {
		  return null;
		}

		let hour = Number(hourText);
		const minute = Number(minuteText);
		if (minute > 59 || minute % stepMinutes !== 0) return null;
		if (period) {
		  if (hour < 1 || hour > 12) return null;
		  hour = hour % 12 + (period === "PM" ? 12 : 0);
		} else if (use24Hour || hour === 0 || hour > 12) {
		  if (hour > 23) return null;
		} else {
		  const current = readTime();
		  hour = hour % 12 + (!current.empty && current.hour >= 12 ? 12 : 0);
		}
		return {hour, minute, empty: false};
	  };
	  const columnButtons = new Map();
	  const makeColumn = (name, values, labelFor) => {
		const column = document.createElement("div");
		column.className = "styled-time-column";
		const label = document.createElement("span");
		label.className = "styled-time-column-label";
		label.textContent = name;
		const list = document.createElement("div");
		list.className = "styled-time-list";
		list.setAttribute("role", "listbox");
		list.setAttribute("aria-label", name);
		const buttons = values.map((value) => {
		  const button = document.createElement("button");
		  button.type = "button";
		  button.dataset.timePart = name.toLowerCase();
		  button.dataset.value = String(value);
		  button.textContent = labelFor(value);
		  button.tabIndex = -1;
		  button.setAttribute("role", "option");
		  list.append(button);
		  return button;
		});
		columnButtons.set(name.toLowerCase(), buttons);
		column.append(label, list);
		columns.append(column);
	  };
	  const hours = Array.from({length: use24Hour ? 24 : 12}, (_, index) => use24Hour ? index : index + 1);
	  const stepMinutes = Math.max(1, Math.floor((Number(input.step) || 60) / 60));
	  const minutes = Array.from({length: 60}, (_, minute) => minute).filter((minute) => minute % stepMinutes === 0);
	  makeColumn("Hour", hours, pad);
	  makeColumn("Minute", minutes, pad);
	  if (!use24Hour) makeColumn("Period", ["AM", "PM"], (period) => period);

	  const done = document.createElement("button");
	  done.type = "button";
	  done.className = "button styled-time-done";
	  done.textContent = "Done";
	  popover.append(done);
	  const allButtons = () => [...columnButtons.values()].flat();
	  const selectedValueFor = (part, time) => {
		if (part === "hour") return String(use24Hour ? time.hour : time.hour % 12 || 12);
		if (part === "minute") return String(time.minute);
		return time.hour < 12 ? "AM" : "PM";
	  };
	  const syncPicker = ({preserveEntry = false} = {}) => {
		const time = readTime();
		if (!preserveEntry) entry.value = time.empty ? "" : formatTime(time);
		entry.placeholder = "Choose a time";
		root.removeAttribute("data-invalid");
		entry.removeAttribute("aria-invalid");
		columnButtons.forEach((buttons, part) => buttons.forEach((button) => {
		  button.setAttribute("aria-selected", String(!time.empty && button.dataset.value === selectedValueFor(part, time)));
		}));
	  };
	  let editingEntry = false;
	  const updateNativeTime = (value, {preserveEntry = false} = {}) => {
		if (input.value === value) {
		  syncPicker({preserveEntry});
		  return;
		}
		editingEntry = preserveEntry;
		input.value = value;
		input.dispatchEvent(new Event("input", {bubbles: true}));
		input.dispatchEvent(new Event("change", {bubbles: true}));
		editingEntry = false;
		syncPicker({preserveEntry});
	  };
	  const setPart = (part, value) => {
		const time = readTime();
		let hour = time.hour;
		let minute = time.minute;
		if (part === "hour") {
		  const selectedHour = Number(value);
		  hour = use24Hour ? selectedHour : (selectedHour % 12) + (hour >= 12 ? 12 : 0);
		} else if (part === "minute") {
		  minute = Number(value);
		} else {
		  hour = value === "PM" ? (hour % 12) + 12 : hour % 12;
		}
		updateNativeTime(`${pad(hour)}:${pad(minute)}`);
	  };
	  const segmentOrder = use24Hour ? ["hour", "minute"] : ["hour", "minute", "period"];
	  const segmentRange = (part) => {
		if (part === "hour") return [0, 2];
		if (part === "minute") return [3, 5];
		return [6, 8];
	  };
	  const segmentAtPosition = (position) => {
		if (position <= 2) return "hour";
		if (position <= 5 || use24Hour) return "minute";
		return "period";
	  };
	  let activeSegment = "hour";
	  let digitBuffer = "";
	  let digitBufferTimer = 0;
	  const resetDigitBuffer = () => {
		digitBuffer = "";
		window.clearTimeout(digitBufferTimer);
	  };
	  const selectTimeSegment = (part = activeSegment) => {
		activeSegment = segmentOrder.includes(part) ? part : "hour";
		const [start, end] = segmentRange(activeSegment);
		entry.setSelectionRange(start, end);
	  };
	  const moveTimeSegment = (direction) => {
		const current = segmentOrder.indexOf(activeSegment);
		const target = current + direction;
		if (target < 0 || target >= segmentOrder.length) return false;
		resetDigitBuffer();
		selectTimeSegment(segmentOrder[target]);
		return true;
	  };
	  const stepTimeSegment = (part, direction) => {
		const time = readTime();
		if (part === "hour") {
		  const displayedHour = use24Hour ? time.hour : time.hour % 12 || 12;
		  const minimum = use24Hour ? 0 : 1;
		  const maximum = use24Hour ? 23 : 12;
		  const next = displayedHour + direction > maximum
			? minimum
			: displayedHour + direction < minimum ? maximum : displayedHour + direction;
		  setPart("hour", String(next));
		} else if (part === "minute") {
		  const next = (time.minute + direction * stepMinutes + 60) % 60;
		  setPart("minute", String(next));
		} else {
		  setPart("period", time.hour < 12 ? "PM" : "AM");
		}
		selectTimeSegment(part);
	  };
	  const typeTimeDigit = (digit) => {
		if (activeSegment === "period") return;
		window.clearTimeout(digitBufferTimer);
		digitBuffer += digit;
		const minimum = activeSegment === "hour" && !use24Hour ? 1 : 0;
		const maximum = activeSegment === "hour" ? (use24Hour ? 23 : 12) : 59;
		let value = Number(digitBuffer);
		if (digitBuffer.length > 2 || value > maximum) {
		  digitBuffer = digit;
		  value = Number(digit);
		}
		if (value >= minimum && value <= maximum) setPart(activeSegment, String(value));
		const firstDigitCompletes = digitBuffer.length === 1 && (
		  (activeSegment === "hour" && Number(digitBuffer) > (use24Hour ? 2 : 1))
		  || (activeSegment === "minute" && Number(digitBuffer) > 5)
		);
		if (digitBuffer.length === 2 || firstDigitCompletes) {
		  resetDigitBuffer();
		  if (!moveTimeSegment(1)) selectTimeSegment(activeSegment);
		} else {
		  digitBufferTimer = window.setTimeout(resetDigitBuffer, 900);
		  selectTimeSegment(activeSegment);
		}
	  };
	  const {open, close: closePicker} = createPopover(root, popover, [entry, toggle], {onOpen: () => {
		positionAnchoredPopover(root, trigger, popover);
		const selected = [...popover.querySelectorAll('[aria-selected="true"]')];
		selected.forEach((button) => button.scrollIntoView({block: "center"}));
		(selected[0] || allButtons()[0])?.focus();
	  }});
	  const openPicker = () => {
		if (entry.disabled) return;
		open();
	  };

	  toggle.addEventListener("click", () => {
		if (popover.hidden) openPicker(); else closePicker({restoreFocus: true});
	  });
	  entry.addEventListener("input", () => {
		const parsed = parseTimeEntry(entry.value);
		if (parsed) {
		  updateNativeTime(`${pad(parsed.hour)}:${pad(parsed.minute)}`, {preserveEntry: true});
		} else {
		  updateNativeTime("", {preserveEntry: true});
		  root.removeAttribute("data-invalid");
		  entry.removeAttribute("aria-invalid");
		}
	  });
	  entry.addEventListener("blur", () => {
		const parsed = parseTimeEntry(entry.value);
		if (parsed) {
		  updateNativeTime(`${pad(parsed.hour)}:${pad(parsed.minute)}`);
		} else if (entry.value.trim()) {
		  root.dataset.invalid = "true";
		  entry.setAttribute("aria-invalid", "true");
		}
	  });
	  entry.addEventListener("click", () => {
		resetDigitBuffer();
		selectTimeSegment(segmentAtPosition(entry.selectionStart ?? 0));
	  });
	  entry.addEventListener("focus", () => {
		if (entry.selectionStart === entry.selectionEnd) selectTimeSegment(segmentAtPosition(entry.selectionStart ?? 0));
	  });
	  entry.addEventListener("keydown", (event) => {
		if (/^\d$/.test(event.key) && activeSegment !== "period") {
		  event.preventDefault();
		  typeTimeDigit(event.key);
		  return;
		}
		if (!use24Hour && activeSegment === "period" && ["a", "p"].includes(event.key.toLowerCase())) {
		  event.preventDefault();
		  resetDigitBuffer();
		  setPart("period", event.key.toLowerCase() === "p" ? "PM" : "AM");
		  selectTimeSegment("period");
		  return;
		}
		if (event.key === "Enter") {
		  const parsed = parseTimeEntry(entry.value);
		  if (!parsed) return;
		  event.preventDefault();
		  updateNativeTime(`${pad(parsed.hour)}:${pad(parsed.minute)}`);
		  selectTimeSegment(activeSegment);
		  return;
		}
		if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
		  if (moveTimeSegment(event.key === "ArrowRight" ? 1 : -1)) event.preventDefault();
		  return;
		}
		if (event.key === "Tab") {
		  if (moveTimeSegment(event.shiftKey ? -1 : 1)) event.preventDefault();
		  return;
		}
		if (event.key === "ArrowDown" || event.key === "ArrowUp") {
		  event.preventDefault();
		  resetDigitBuffer();
		  stepTimeSegment(activeSegment, event.key === "ArrowUp" ? 1 : -1);
		}
	  });
	  columns.addEventListener("click", (event) => {
		const button = event.target.closest("[data-time-part]");
		if (button) setPart(button.dataset.timePart, button.dataset.value);
	  });
	  columns.addEventListener("keydown", (event) => {
		const button = event.target.closest("[data-time-part]");
		if (!button || !["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
		const buttons = columnButtons.get(button.dataset.timePart) || [];
		const current = buttons.indexOf(button);
		let target = current;
		if (event.key === "ArrowDown") target = (current + 1) % buttons.length;
		else if (event.key === "ArrowUp") target = (current - 1 + buttons.length) % buttons.length;
		else target = event.key === "Home" ? 0 : buttons.length - 1;
		event.preventDefault();
		buttons[target]?.focus();
		buttons[target]?.scrollIntoView({block: "nearest"});
	  });
	  popover.addEventListener("keydown", (event) => {
		if (event.key === "Escape") {
		  event.preventDefault();
		  closePicker({restoreFocus: true});
		}
	  });
	  done.addEventListener("click", () => closePicker({restoreFocus: true}));
	  input.addEventListener("input", () => syncPicker({preserveEntry: editingEntry}));
	  input.addEventListener("change", () => syncPicker({preserveEntry: editingEntry}));
	  input.addEventListener("invalid", (event) => {
		event.preventDefault();
		root.dataset.invalid = "true";
		entry.setAttribute("aria-invalid", "true");
		entry.focus();
	  });
	  const disabledObserver = new MutationObserver(() => {
		entry.disabled = input.disabled;
		toggle.disabled = input.disabled;
		root.dataset.disabled = String(input.disabled);
		if (input.disabled) closePicker();
	  });
	  disabledObserver.observe(input, {attributes: true, attributeFilter: ["disabled"]});
	  root.sableDispose = () => {
		closePicker();
		resetDigitBuffer();
		disabledObserver.disconnect();
		root.sableClosePopover = null;
		root.sableDispose = null;
	  };
	  entry.disabled = input.disabled;
	  toggle.disabled = input.disabled;
	  root.dataset.disabled = String(input.disabled);
	  syncPicker();
	};

	// One range picker drives both the dashboard's custom range and the query
	// log's time window. The dashboard hangs a form off it and submits on Apply;
	// the log filter has no form of its own and only writes the hidden bounds
	// the surrounding filter form already posts.
	const setupRangePicker = (popover) => {
	  if (popover.dataset.rangeReady === "true") return;
	  popover.dataset.rangeReady = "true";

	  const root = popover.closest("[data-range-root]");
	  if (!root) return;
	  const triggers = [...root.querySelectorAll("[data-range-open]")];
	  const form = popover.querySelector("[data-range-form]");
	  const grid = popover.querySelector("[data-calendar-grid]");
	  const monthSelect = popover.querySelector("[data-calendar-month]");
	  const yearSelect = popover.querySelector("[data-calendar-year]");
	  const previous = popover.querySelector("[data-calendar-previous]");
	  const next = popover.querySelector("[data-calendar-next]");
	  const startValue = root.querySelector("[data-range-start]");
	  const endValue = root.querySelector("[data-range-end]");
	  const startTime = popover.querySelector("[data-range-start-time]");
	  const endTime = popover.querySelector("[data-range-end-time]");
	  const error = popover.querySelector("[data-range-error]");
	  const applyButton = popover.querySelector("[data-range-apply]");
	  const clearButton = popover.querySelector("[data-range-clear]");
	  const triggerLabel = root.querySelector("[data-range-label]");
	  if (!grid || !monthSelect || !yearSelect || !startValue || !endValue || !startTime || !endTime) return;

	  const pad = (value) => String(value).padStart(2, "0");
	  const dateKey = (date) => `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
	  const parseDate = (value) => {
		const [year, month, day] = value.slice(0, 10).split("-").map(Number);
		return new Date(year, month - 1, day, 12);
	  };
	  const today = new Date();
	  const todayKey = dateKey(today);
	  const minimumYear = today.getFullYear() - 10;
	  let selectedStart = startValue.value.slice(0, 10) || dateKey(new Date(today.getTime() - 7 * 86400000));
	  let selectedEnd = endValue.value.slice(0, 10) || todayKey;
	  let cursor = parseDate(selectedStart);
	  let awaitingEnd = false;
	  const rangeWasApplied = triggers.some((trigger) => trigger.classList.contains("active"));

	  startTime.value = startValue.value.slice(11, 16) || "00:00";
	  endTime.value = endValue.value.slice(11, 16) || popover.dataset.rangeDefaultEndTime || "00:00";
	  for (let year = minimumYear; year <= today.getFullYear(); year++) {
		const option = document.createElement("option");
		option.value = String(year);
		option.textContent = String(year);
		yearSelect.append(option);
	  }

	  const momentLabel = (value) => {
		const moment = new Date(value);
		if (Number.isNaN(moment.getTime())) return value;
		const day = moment.toLocaleDateString(undefined, {month: "short", day: "numeric"});
		return `${day}, ${pad(moment.getHours())}:${pad(moment.getMinutes())}`;
	  };
	  const syncTriggerLabel = () => {
		if (!triggerLabel) return;
		if (!startValue.value && !endValue.value) triggerLabel.textContent = "Any time";
		else if (startValue.value && endValue.value) triggerLabel.textContent = `${momentLabel(startValue.value)} – ${momentLabel(endValue.value)}`;
		else triggerLabel.textContent = startValue.value ? `After ${momentLabel(startValue.value)}` : `Before ${momentLabel(endValue.value)}`;
	  };

	  const syncValues = () => {
		startValue.value = startTime.value ? `${selectedStart}T${startTime.value}` : "";
		endValue.value = endTime.value ? `${selectedEnd}T${endTime.value}` : "";
		if (error) error.hidden = true;
	  };

	  const validate = (showError = false) => {
		const start = new Date(startValue.value);
		const end = new Date(endValue.value);
		let message = "";
		if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
		  message = "Select both a From and To time.";
		} else if (start >= end) {
		  message = "The From time must be before the To time.";
		}
		if (showError && error) {
		  error.textContent = message;
		  error.hidden = !message;
		}
		return !message;
	  };

	  const updateMonthOptions = () => {
		const selectedYear = Number(yearSelect.value);
		[...monthSelect.options].forEach((option) => {
		  option.disabled = selectedYear === today.getFullYear() && Number(option.value) > today.getMonth();
		});
	  };

	  const renderCalendar = (focusValue = "") => {
		monthSelect.value = String(cursor.getMonth());
		yearSelect.value = String(cursor.getFullYear());
		updateMonthOptions();
		monthSelect.sableSyncStyledSelect?.();
		yearSelect.sableSyncStyledSelect?.();
		previous.disabled = cursor.getFullYear() === minimumYear && cursor.getMonth() === 0;
		next.disabled = cursor.getFullYear() === today.getFullYear() && cursor.getMonth() === today.getMonth();

		const first = new Date(cursor.getFullYear(), cursor.getMonth(), 1, 12);
		const gridStart = new Date(first);
		gridStart.setDate(1 - first.getDay());
		const fragment = document.createDocumentFragment();
		for (let index = 0; index < 42; index++) {
		  const date = new Date(gridStart);
		  date.setDate(gridStart.getDate() + index);
		  const value = dateKey(date);
		  const cell = document.createElement("div");
		  const button = document.createElement("button");
		  cell.className = "calendar-day";
		  if (date.getMonth() !== cursor.getMonth()) cell.classList.add("outside-month");
		  if (value === todayKey) cell.classList.add("today");
		  if (value >= selectedStart && value <= selectedEnd) cell.classList.add("in-range");
		  if (value === selectedStart) cell.classList.add("range-start");
		  if (value === selectedEnd) cell.classList.add("range-end");
		  button.type = "button";
		  button.dataset.rangeDate = value;
		  button.textContent = String(date.getDate());
		  button.disabled = date.getFullYear() < minimumYear || value > todayKey;
		  button.tabIndex = value === dateKey(cursor) ? 0 : -1;
		  button.setAttribute("aria-label", date.toLocaleDateString(undefined, {year: "numeric", month: "long", day: "numeric"}));
		  button.setAttribute("aria-pressed", String(value >= selectedStart && value <= selectedEnd));
		  cell.append(button);
		  fragment.append(cell);
		}
		grid.replaceChildren(fragment);
		if (focusValue) grid.querySelector(`[data-range-date="${CSS.escape(focusValue)}"]`)?.focus();
	  };

	  const {close, toggle} = createPopover(root, popover, triggers, {
		escape: true,
		focusTarget: () => triggers.find((trigger) => trigger.offsetParent !== null),
		onOpen: () => {
		  triggers.forEach((trigger) => {
			trigger.classList.add("picker-open");
			if (trigger.hasAttribute("aria-pressed")) trigger.setAttribute("aria-pressed", "true");
		  });
		  renderCalendar();
		},
		onClose: () => triggers.forEach((trigger) => {
		  trigger.classList.remove("picker-open");
		  if (!rangeWasApplied && trigger.hasAttribute("aria-pressed")) trigger.setAttribute("aria-pressed", "false");
		}),
	  });

	  triggers.forEach((trigger) => trigger.addEventListener("click", toggle));
	  previous.addEventListener("click", () => {
		cursor = new Date(cursor.getFullYear(), cursor.getMonth() - 1, 1, 12);
		renderCalendar();
	  });
	  grid.addEventListener("keydown", (event) => {
		const button = event.target.closest("[data-range-date]");
		if (!button) return;
		const active = parseDate(button.dataset.rangeDate);
		let target = new Date(active);
		if (event.key === "ArrowLeft") target.setDate(target.getDate() - 1);
		else if (event.key === "ArrowRight") target.setDate(target.getDate() + 1);
		else if (event.key === "ArrowUp") target.setDate(target.getDate() - 7);
		else if (event.key === "ArrowDown") target.setDate(target.getDate() + 7);
		else if (event.key === "Home") target.setDate(target.getDate() - target.getDay());
		else if (event.key === "End") target.setDate(target.getDate() + (6 - target.getDay()));
		else if (event.key === "PageUp") target.setMonth(target.getMonth() - 1);
		else if (event.key === "PageDown") target.setMonth(target.getMonth() + 1);
		else return;
		event.preventDefault();
		const earliest = new Date(minimumYear, 0, 1, 12);
		if (target < earliest) target = earliest;
		if (target > today) target = new Date(today.getFullYear(), today.getMonth(), today.getDate(), 12);
		cursor = target;
		renderCalendar(dateKey(target));
	  });
	  next.addEventListener("click", () => {
		cursor = new Date(cursor.getFullYear(), cursor.getMonth() + 1, 1, 12);
		renderCalendar();
	  });
	  monthSelect.addEventListener("change", () => {
		cursor = new Date(Number(yearSelect.value), Number(monthSelect.value), 1, 12);
		renderCalendar();
	  });
	  yearSelect.addEventListener("change", () => {
		const month = Number(yearSelect.value) === today.getFullYear()
		  ? Math.min(Number(monthSelect.value), today.getMonth())
		  : Number(monthSelect.value);
		cursor = new Date(Number(yearSelect.value), month, 1, 12);
		renderCalendar();
	  });
	  grid.addEventListener("click", (event) => {
		const button = event.target.closest("[data-range-date]");
		if (!button || button.disabled) return;
		const value = button.dataset.rangeDate;
		if (!awaitingEnd) {
		  selectedStart = value;
		  selectedEnd = value;
		  awaitingEnd = true;
		} else {
		  const previousStart = selectedStart;
		  selectedStart = value < previousStart ? value : previousStart;
		  selectedEnd = value < previousStart ? previousStart : value;
		  awaitingEnd = false;
		}
		cursor = parseDate(value);
		syncValues();
		renderCalendar(value);
	  });
	  startTime.addEventListener("input", syncValues);
	  endTime.addEventListener("input", syncValues);
	  form?.addEventListener("htmx:before:request", (event) => {
		if (!validate(true)) event.preventDefault();
	  });
	  // Without a form of its own, Apply just commits the window to the hidden
	  // bounds and hands the panel back to whatever submits them.
	  if (!form) {
		applyButton?.addEventListener("click", () => {
		  syncValues();
		  if (!validate(true)) return;
		  syncTriggerLabel();
		  close({restoreFocus: true});
		});
		clearButton?.addEventListener("click", () => {
		  startValue.value = "";
		  endValue.value = "";
		  if (error) error.hidden = true;
		  syncTriggerLabel();
		  close({restoreFocus: true});
		});
	  }
	  if (form) syncValues();
	};

	// The live refresh swaps the chart out from under the pointer, so the last
	// known pointer position is what lets a fresh plot redraw the reading the
	// old one was showing.
	const pointerPosition = {x: null, y: null};
	document.addEventListener("pointermove", (event) => {
	  pointerPosition.x = event.clientX;
	  pointerPosition.y = event.clientY;
	}, {passive: true});

	// A chart tooltip (components.ChartTooltip) holds a label and one row per
	// series: a swatch, the series name, and its value.
	const chartTooltipLabel = (text = "") => {
	  const label = document.createElement("div");
	  label.className = "chart-tooltip-time";
	  label.textContent = text;
	  return label;
	};
	const chartTooltipRow = (name = "", value = "") => {
	  const row = document.createElement("div");
	  row.className = "chart-tooltip-row";
	  const swatch = document.createElement("i");
	  const label = document.createElement("span");
	  label.textContent = name;
	  const amount = document.createElement("b");
	  amount.textContent = value;
	  row.append(swatch, label, amount);
	  return {row, swatch, name: label, amount};
	};
	// placeChartTooltip keeps a shown tooltip inside its chart's width by
	// height box. Leaving top out keeps the tooltip's own top.
	const placeChartTooltip = (tooltip, width, height, left, top) => {
	  tooltip.style.left = `${Math.max(0, Math.min(left, width - tooltip.offsetWidth))}px`;
	  if (top !== undefined) tooltip.style.top = `${Math.max(0, Math.min(top, height - tooltip.offsetHeight))}px`;
	};

	const setupQueryChartHover = (plot) => {
	  if (!plot || plot.dataset.chartHoverReady === "true") return;
	  plot.dataset.chartHoverReady = "true";

	  const layer = plot.querySelector("[data-chart-hover-layer]");
	  const tooltip = plot.querySelector("[data-chart-tooltip]");
	  const keyboardStatus = plot.querySelector("[data-chart-keyboard-status]");
	  const svg = plot.querySelector("svg");
	  if (!layer || !tooltip || !svg) return;
	  let data;
	  try {
		data = JSON.parse(plot.dataset.chartPoints || "null");
	  } catch (_) {
		return;
	  }
	  if (!data?.x?.length || !data.series?.length) return;
	  const box = data.box;

	  const series = data.series.map((entry) => {
		const line = svg.querySelector(`.chart-series.${entry.class}`);
		return {...entry, color: line ? getComputedStyle(line).stroke : "currentColor"};
	  });

	  const crosshair = document.createElement("div");
	  crosshair.className = "chart-crosshair";
	  layer.append(crosshair);
	  const markers = series.map((entry) => {
		const marker = document.createElement("div");
		marker.className = "chart-marker";
		marker.style.background = entry.color;
		layer.append(marker);
		return marker;
	  });

	  const time = chartTooltipLabel();
	  tooltip.append(time);
	  const amounts = series.map((entry) => {
		const {row, swatch, amount} = chartTooltipRow(entry.label);
		swatch.style.background = entry.color;
		tooltip.append(row);
		return amount;
	  });

	  const nearestIndex = (clientX) => {
		const rect = svg.getBoundingClientRect();
		if (!rect.width) return -1;
		const x = ((clientX - rect.left) / rect.width) * box.width;
		let closest = 0;
		for (let index = 1; index < data.x.length; index += 1) {
		  if (Math.abs(data.x[index] - x) < Math.abs(data.x[closest] - x)) closest = index;
		}
		return closest;
	  };

	  let keyboardIndex = data.x.length - 1;
	  const show = (index, clientY, announceSample = false) => {
		const rect = svg.getBoundingClientRect();
		const ratio = data.x[index] / box.width;
		crosshair.style.left = `${ratio * 100}%`;
		series.forEach((entry, position) => {
		  const value = entry.values[index] || 0;
		  const y = box.bottom - (data.max ? value / data.max : 0) * (box.bottom - box.top);
		  markers[position].style.left = `${ratio * 100}%`;
		  markers[position].style.top = `${(y / box.height) * 100}%`;
		  amounts[position].textContent = value.toLocaleString();
		});
		time.textContent = data.times[index] || "";
		if (announceSample && keyboardStatus) {
		  keyboardStatus.textContent = [data.times[index] || "Sample", ...series.map((entry) => `${entry.label}: ${(entry.values[index] || 0).toLocaleString()}`)].join(". ");
		}
		layer.hidden = false;
		tooltip.hidden = false;
		const left = ratio * rect.width;
		const width = tooltip.offsetWidth;
		const flipped = left + 14 + width > rect.width ? left - 14 - width : left + 14;
		const top = (clientY ?? rect.top + rect.height / 2) - rect.top - tooltip.offsetHeight / 2;
		placeChartTooltip(tooltip, rect.width, rect.height, flipped, top);
	  };

	  const hide = () => {
		layer.hidden = true;
		tooltip.hidden = true;
	  };

	  const track = (event) => {
		const index = nearestIndex(event.clientX);
		if (index < 0) return;
		show(index, event.clientY);
	  };

	  plot.addEventListener("pointerenter", track);
	  plot.addEventListener("pointermove", track);
	  plot.addEventListener("pointerleave", hide);
	  plot.addEventListener("pointercancel", hide);
	  plot.addEventListener("focus", () => {
		keyboardIndex = Math.max(0, data.x.length - 1);
		show(keyboardIndex, undefined, true);
	  });
	  plot.addEventListener("keydown", (event) => {
		let next = keyboardIndex;
		if (event.key === "ArrowLeft") next--;
		else if (event.key === "ArrowRight") next++;
		else if (event.key === "Home") next = 0;
		else if (event.key === "End") next = data.x.length - 1;
		else if (event.key === "Escape") { hide(); return; }
		else return;
		event.preventDefault();
		keyboardIndex = Math.max(0, Math.min(next, data.x.length - 1));
		show(keyboardIndex, undefined, true);
	  });
	  plot.addEventListener("blur", hide);

	  // A refresh replaces this plot while the pointer rests on it, and a
	  // replaced element never sees another pointer event until the pointer
	  // moves. Redraw for where the pointer already is so the reading survives
	  // the swap with fresh numbers.
	  if (pointerPosition.x === null) return;
	  const under = document.elementFromPoint(pointerPosition.x, pointerPosition.y);
	  if (!plot.matches(":hover") && !plot.contains(under)) return;
	  const resumed = nearestIndex(pointerPosition.x);
	  if (resumed >= 0) show(resumed, pointerPosition.y);
	};

	// Isotope's doughnuts read out on hover, so each segment carries its own
	// label, count, and share and the panel lights the matching legend row.
	const setupDonutChart = (panel) => {
	  if (!panel || panel.dataset.donutHoverReady === "true") return;
	  panel.dataset.donutHoverReady = "true";

	  const tooltip = panel.querySelector("[data-chart-tooltip]");
	  const segments = [...panel.querySelectorAll("[data-donut-segment]")];
	  const legends = [...panel.querySelectorAll("[data-donut-legend]")];
	  if (!tooltip || !segments.length) return;

	  const {row, swatch, name, amount} = chartTooltipRow();
	  const share = document.createElement("div");
	  share.className = "chart-tooltip-share";
	  tooltip.append(row, share);

	  const segmentFor = (node) => {
		const segment = node?.closest?.("[data-donut-segment]");
		if (segment && panel.contains(segment)) return segment;
		const legend = node?.closest?.("[data-donut-legend]");
		if (!legend || !panel.contains(legend)) return null;
		return segments.find((entry) => entry.dataset.donutSegment === legend.dataset.donutLegend) || null;
	  };

	  const place = (clientX, clientY) => {
		const rect = panel.getBoundingClientRect();
		placeChartTooltip(tooltip, rect.width, rect.height, clientX - rect.left + 14, clientY - rect.top + 14);
	  };

	  const show = (segment, clientX, clientY) => {
		const index = segment.dataset.donutSegment;
		swatch.style.background = getComputedStyle(segment).stroke;
		name.textContent = segment.dataset.donutLabel || "";
		amount.textContent = segment.dataset.donutValue || "";
		share.textContent = segment.dataset.donutShare || "";
		segments.forEach((entry) => entry.classList.toggle("is-active", entry === segment));
		legends.forEach((entry) => entry.classList.toggle("is-active", entry.dataset.donutLegend === index));
		panel.classList.add("is-donut-active");
		tooltip.hidden = false;
		place(clientX, clientY);
	  };

	  const hide = () => {
		panel.classList.remove("is-donut-active");
		segments.forEach((entry) => entry.classList.remove("is-active"));
		legends.forEach((entry) => entry.classList.remove("is-active"));
		tooltip.hidden = true;
	  };

	  const track = (event) => {
		const segment = segmentFor(event.target);
		if (!segment) { hide(); return; }
		show(segment, event.clientX, event.clientY);
	  };

	  panel.addEventListener("pointerenter", track);
	  panel.addEventListener("pointermove", track);
	  panel.addEventListener("pointerleave", hide);
	  panel.addEventListener("pointercancel", hide);
	  panel.addEventListener("focusin", (event) => {
		const segment = segmentFor(event.target);
		if (!segment) return;
		const rect = event.target.getBoundingClientRect();
		show(segment, rect.left + rect.width / 2, rect.top + rect.height / 2);
	  });
	  panel.addEventListener("focusout", () => window.setTimeout(() => {
		if (!panel.contains(document.activeElement)) hide();
	  }));
	  panel.addEventListener("keydown", (event) => {
		const current = event.target.closest?.("[data-donut-legend]");
		if (!current) return;
		let index = legends.indexOf(current);
		if (event.key === "ArrowLeft" || event.key === "ArrowUp") index--;
		else if (event.key === "ArrowRight" || event.key === "ArrowDown") index++;
		else if (event.key === "Home") index = 0;
		else if (event.key === "End") index = legends.length - 1;
		else return;
		event.preventDefault();
		legends[(index + legends.length) % legends.length]?.focus();
	  });

	  // The dashboard refreshes under a resting pointer, and the replacement
	  // panel never sees a pointer event until the pointer moves. Redraw for
	  // where the pointer already is so the reading survives the swap.
	  if (pointerPosition.x === null) return;
	  const resumed = segmentFor(document.elementFromPoint(pointerPosition.x, pointerPosition.y));
	  if (resumed) show(resumed, pointerPosition.x, pointerPosition.y);
	};

	// Insights' evidence charts split their width into one slot per bar. The
	// slot under the pointer, the one a finger taps or drags across, or the one
	// the arrow keys step to shows its reading in a tooltip at the top of the
	// chart while the other bars fade back. A tap's reading stays up, since a
	// finger has nothing to hover with, until a tap lands outside the chart.
	const setupInsightChart = (frame) => {
	  if (!frame || frame.dataset.insightChartReady === "true") return;
	  frame.dataset.insightChartReady = "true";

	  const tooltip = frame.querySelector("[data-chart-tooltip]");
	  const status = frame.querySelector("[data-chart-keyboard-status]");
	  const svg = frame.querySelector("svg");
	  let readings;
	  try {
		readings = JSON.parse(frame.dataset.chartReadings || "null");
	  } catch (_) {
		return;
	  }
	  if (!tooltip || !svg || !readings?.length) return;
	  const marks = [...svg.querySelectorAll("[data-chart-slot]")];
	  const focusSlot = Math.max(0, Math.min(Number.parseInt(frame.dataset.chartFocus, 10) || 0, readings.length - 1));
	  let current = -1;

	  const show = (slot, announce = false) => {
		const reading = readings[slot];
		if (!reading) return;
		current = slot;
		frame.classList.add("is-reading");
		marks.forEach((mark) => mark.classList.toggle("is-active", mark.dataset.chartSlot === String(slot)));
		const rows = (reading.rows || []).map((entry) => {
		  const {row, swatch} = chartTooltipRow(entry.series, entry.value);
		  swatch.className = `insight-chart-swatch ${entry.key}`;
		  return row;
		});
		tooltip.replaceChildren(chartTooltipLabel(reading.label), ...rows);
		tooltip.hidden = false;
		// Beside the bar rather than over it, and on its left near the edge.
		const box = frame.getBoundingClientRect();
		const plot = svg.getBoundingClientRect();
		const center = plot.left - box.left + ((slot + .5) / readings.length) * plot.width;
		const width = tooltip.offsetWidth;
		const left = center + 12 + width > box.width ? center - 12 - width : center + 12;
		placeChartTooltip(tooltip, box.width, box.height, left);
		if (announce && status) {
		  status.textContent = [reading.label, ...(reading.rows || []).map((entry) => `${entry.series}: ${entry.value}`)].join(". ");
		}
	  };

	  const hide = () => {
		current = -1;
		frame.classList.remove("is-reading");
		marks.forEach((mark) => mark.classList.remove("is-active"));
		tooltip.hidden = true;
	  };
	  frame.sableHideReading = hide;

	  const track = (event) => {
		const plot = svg.getBoundingClientRect();
		if (!plot.width) return;
		const slot = Math.floor(((event.clientX - plot.left) / plot.width) * readings.length);
		const clamped = Math.max(0, Math.min(slot, readings.length - 1));
		if (clamped !== current) show(clamped);
	  };

	  frame.addEventListener("pointerdown", track);
	  frame.addEventListener("pointermove", (event) => {
		if (event.pointerType === "mouse" || event.buttons) track(event);
	  });
	  frame.addEventListener("pointerleave", (event) => {
		if (event.pointerType === "mouse" && !frame.matches(":focus-visible")) hide();
	  });
	  // A tap focuses the chart too; only a keyboard arrival starts a reading.
	  frame.addEventListener("focus", () => {
		if (frame.matches(":focus-visible")) show(current >= 0 ? current : focusSlot, true);
	  });
	  frame.addEventListener("blur", hide);
	  frame.addEventListener("keydown", (event) => {
		let next = current >= 0 ? current : focusSlot;
		if (event.key === "ArrowLeft") next--;
		else if (event.key === "ArrowRight") next++;
		else if (event.key === "Home") next = 0;
		else if (event.key === "End") next = readings.length - 1;
		else if (event.key === "Escape") { hide(); return; }
		else return;
		event.preventDefault();
		show(Math.max(0, Math.min(next, readings.length - 1)), true);
	  });
	};
	document.addEventListener("pointerdown", (event) => {
	  document.querySelectorAll("[data-insight-chart].is-reading").forEach((frame) => {
		if (!frame.contains(event.target)) frame.sableHideReading?.();
	  });
	});

  // Alert destination headers are rows of name and value; the form posts them
  // as parallel lists, so adding and removing rows needs no bookkeeping.
  document.addEventListener("click", (event) => {
    const add = event.target.closest("[data-alert-header-add]");
    if (add) {
      const form = add.closest("form");
      const row = form?.querySelector("[data-alert-header-template]")?.content.firstElementChild?.cloneNode(true);
      if (!row) return;
      form.querySelector("[data-alert-headers]").append(row);
      row.querySelector("input")?.focus();
      return;
    }
    const remove = event.target.closest("[data-alert-header-remove]");
    if (remove) {
      const form = remove.closest("form");
      remove.closest("[data-alert-header]")?.remove();
      form?.querySelector("[data-alert-header-add]")?.focus();
    }
  });

  // Each format shows only its own setup: parts marked data-alert-for list
  // the formats they belong to. Pushover always posts to its own API, so it
  // has no URL to ask for. A saved URL keeps its placeholder whatever the
  // format, since leaving the field blank keeps it.
  document.addEventListener("change", (event) => {
    if (!event.target.matches?.('[data-alert-destination-form] input[name="format"]')) return;
    const form = event.target.form;
    const kind = event.target.value;
    form?.querySelectorAll("[data-alert-for]").forEach((part) => {
      part.hidden = !part.dataset.alertFor.split(" ").includes(kind);
    });
    const url = form?.querySelector('input[name="url"]');
    const placeholder = url?.dataset[`placeholder${kind[0].toUpperCase()}${kind.slice(1)}`];
    if (placeholder && !url.hasAttribute("data-saved")) url.placeholder = placeholder;
    // An open preview follows the format.
    if (form?.querySelector("[data-alert-preview-popover]:popover-open")) form.querySelector("[data-alert-preview]")?.click();
  });
  // The preview drops out of its button like Sable's other menus, flipping
  // above only when there is no room below, so looking at it never changes
  // the dialog's size.
  const alertPreviewTrigger = (popover) => popover.closest("form")?.querySelector("[data-alert-preview]");
  const positionAlertPreview = (popover) => {
    const trigger = alertPreviewTrigger(popover);
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    const inset = 8;
    const gap = 4;
    const width = Math.min(34 * 16, window.innerWidth - inset * 2);
    const above = rect.top - inset - gap;
    const below = window.innerHeight - rect.bottom - inset - gap;
    popover.style.width = `${width}px`;
    popover.style.maxHeight = "";
    const wanted = Math.min(popover.scrollHeight, 28 * 16);
    // Like a menu, it stays below and scrolls unless there is barely any room.
    const side = below >= Math.min(wanted, 15 * 16) || below >= above ? "bottom" : "top";
    popover.dataset.side = side;
    popover.style.maxHeight = `${Math.max(120, Math.min(28 * 16, side === "bottom" ? below : above))}px`;
    popover.style.left = `${Math.min(Math.max(rect.left, inset), window.innerWidth - inset - width)}px`;
    const height = popover.getBoundingClientRect().height;
    popover.style.top = `${side === "top" ? rect.top - gap - height : rect.bottom + gap}px`;
  };
  document.body.addEventListener("htmx:after:swap", (event) => {
    const popover = event.detail?.ctx?.target;
    if (!popover?.matches?.("[data-alert-preview-popover]")) return;
    if (!popover.matches(":popover-open")) popover.showPopover();
    positionAlertPreview(popover);
  });
  document.addEventListener("toggle", (event) => {
    if (!event.target.matches?.("[data-alert-preview-popover]")) return;
    alertPreviewTrigger(event.target)?.setAttribute("aria-expanded", String(event.newState === "open"));
  }, true);
  // Pressing Preview again closes it. A pointer press outside the popover
  // light-dismisses it before the click lands, so remember it was open.
  document.addEventListener("pointerdown", (event) => {
    const trigger = event.target.closest?.("[data-alert-preview]");
    if (!trigger) return;
    trigger.dataset.previewWasOpen = String(!!trigger.form?.querySelector("[data-alert-preview-popover]:popover-open"));
  }, true);
  document.addEventListener("click", (event) => {
    const trigger = event.target.closest?.("[data-alert-preview]");
    if (!trigger) return;
    const popover = trigger.form?.querySelector("[data-alert-preview-popover]");
    const wasOpen = trigger.dataset.previewWasOpen === "true" || popover?.matches(":popover-open");
    delete trigger.dataset.previewWasOpen;
    // A click the format change sends only refreshes an open preview.
    if (!wasOpen || !event.isTrusted) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (popover?.matches(":popover-open")) popover.hidePopover();
  }, true);
  window.addEventListener("resize", () => {
    document.querySelectorAll("[data-alert-preview-popover]:popover-open").forEach(positionAlertPreview);
  });

  // Browser alerts. Nothing is installed in a browser until someone turns
  // alerts on in it: then Sable's service worker is registered, the browser
  // asks for permission, and it subscribes with Sable's push key.
  const pushSupported = () => "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
  // The card says what this browser can do: turn alerts on, already has,
  // or cannot, and why. Each state shows only its own parts.
  const setPushState = (panel, state, error = "") => {
    const card = panel.querySelector("[data-push-card]");
    if (!card) return;
    card.dataset.pushState = state;
    card.querySelectorAll("[data-push-when]").forEach((part) => {
      part.hidden = part.dataset.pushWhen !== state;
    });
    const message = card.querySelector("[data-push-error]");
    message.textContent = error;
    message.hidden = !error;
  };
  const base64URLBytes = (value) => {
    const padded = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
    return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
  };
  // The server names each browser by a hash of its endpoint, so the page can
  // find this browser in the list without the server knowing which it is.
  const pushBrowserID = async (endpoint) => {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(endpoint)));
    return btoa(String.fromCharCode(...digest.slice(0, 12))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const showPushState = async (panel) => {
    if (!panel?.querySelector("[data-push-card]")) return;
    if (!window.isSecureContext) return setPushState(panel, "insecure");
    if (!pushSupported()) return setPushState(panel, "unsupported");
    if (Notification.permission === "denied") return setPushState(panel, "blocked");
    setPushState(panel, "ready");
    try {
      const registration = await navigator.serviceWorker.getRegistration("/");
      const subscription = await registration?.pushManager.getSubscription().catch(() => null);
      const row = subscription && panel.querySelector(`[data-push-browser="${await pushBrowserID(subscription.endpoint)}"]`);
      if (!row) return;
      row.querySelector("[data-push-this]")?.removeAttribute("hidden");
      setPushState(panel, "on");
    } catch {
      // The card still offers to turn alerts on; this browser just is not
      // marked in the list.
    }
  };
  const turnOnPush = async (panel) => {
    const enable = panel.querySelector("[data-push-enable]");
    enable.disabled = true;
    try {
      if (await Notification.requestPermission() !== "granted") {
        setPushState(panel, Notification.permission === "denied" ? "blocked" : "ready");
        return;
      }
      const answer = await fetch("/ui/settings/alerts/browsers/key", {credentials: "same-origin", headers: {Accept: "application/json"}});
      const {key, error} = await answer.json();
      if (!answer.ok || !key) throw new Error(error || "Sable could not start browser alerts.");
      await navigator.serviceWorker.register("/sw.js", {scope: "/"});
      // Push belongs to the active worker, which register() may not hand back
      // yet on a first visit.
      const registration = await navigator.serviceWorker.ready;
      const serverKey = base64URLBytes(key);
      // A browser that cannot read back an old subscription can still make a
      // new one, so a failed look is no reason to stop.
      let subscription = await registration.pushManager.getSubscription().catch(() => null);
      // A subscription made for another key cannot receive Sable's pushes.
      const current = subscription?.options.applicationServerKey;
      if (subscription && !(current && new Uint8Array(current).every((byte, index) => byte === serverKey[index]))) {
        await subscription.unsubscribe();
        subscription = null;
      }
      try {
        subscription ||= await registration.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: serverKey});
      } catch (error) {
        // A browser whose push service is switched off fails here with a
        // message that does not say so: Brave until Google's push is allowed,
        // and Firefox or Zen with dom.push.connection.enabled turned off.
        if (!/push (service|subscription)/i.test(error.message)) throw error;
        throw new Error(/Firefox\//.test(navigator.userAgent) ?
          "This browser's push service is off. Open about:config, set dom.push.connection.enabled to true, restart the browser, then try again." :
          "This browser's push service is off. In Brave, turn on Use Google services for push messaging in Settings, then try again.");
      }
      const form = panel.querySelector("[data-push-form]");
      form.querySelector("[data-push-subscription]").value = JSON.stringify(subscription);
      form.requestSubmit();
    } catch (error) {
      setPushState(panel, "ready", error.message || "This browser could not turn on alerts.");
    } finally {
      enable.disabled = false;
    }
  };
  const alertPushPanel = () => document.querySelector("#alerts-panel [data-push-panel]");
  document.addEventListener("click", (event) => {
    const enable = event.target.closest("[data-push-enable]");
    if (enable) turnOnPush(enable.closest("[data-push-panel]"));
  });
  // The Alerts panel swaps itself, which htmx reports on the document when
  // the button that asked went with it.
  document.addEventListener("htmx:after:swap", () => showPushState(alertPushPanel()));
  showPushState(alertPushPanel());

  // A rule set's app picker narrows its tiles to the apps whose names match
  // what was typed, and hides a category with none left.
  document.addEventListener("input", (event) => {
    const search = event.target.closest?.("[data-app-picker-search]");
    if (!search) return;
    const form = search.closest("form");
    const typed = search.value.trim().toLowerCase();
    let shown = 0;
    form.querySelectorAll("[data-app-group]").forEach((group) => {
      let matches = 0;
      group.querySelectorAll("[data-app-name]").forEach((choice) => {
        const match = choice.dataset.appName.includes(typed);
        choice.hidden = !match;
        if (match) matches++;
      });
      group.hidden = matches === 0;
      shown += matches;
    });
    form.querySelector("[data-app-picker-empty]").hidden = shown > 0;
  });
  // Enter in the search narrows the tiles; it does not save the picker.
  document.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && event.target.closest?.("[data-app-picker-search]")) event.preventDefault();
  });

  // Add Destination and each Edit button load a fresh form into the dialog,
  // then open it, so the dialog never shows the form it held before and focus
  // lands on the new form's first field.
  document.addEventListener("htmx:after:swap", (event) => {
    const ctx = event.detail?.ctx;
    const dialog = document.getElementById(ctx?.sourceElement?.dataset?.dialogLoad || "");
    if (!dialog || !ctx.response || ctx.response.status >= 400) return;
    showRoutedDialog(dialog, false, ctx.sourceElement);
  });
  // A search or filter on Query Logs swaps only the panel, so the address
  // follows it: a reload, a bookmark, or a shared link shows the same rows.
  document.addEventListener("htmx:after:swap", () => {
    const panel = document.getElementById("query-logs-panel");
    const address = new URL(window.location.href);
    if (!panel?.dataset.pageUrl || address.pathname !== "/logs" || address.searchParams.get("tab") !== "queries") return;
    const next = new URL(panel.dataset.pageUrl, window.location.origin);
    if (next.search !== address.search) window.history.replaceState(window.history.state, "", next.pathname + next.search + address.hash);
  });
  // A Watch link from Query Logs or a device opens Settings with the Add
  // Watch dialog loading. Once it opens, the link's details leave the address,
  // so a reload does not open it again.
  document.addEventListener("htmx:after:swap", (event) => {
    const source = event.detail?.ctx?.sourceElement;
    if (!source?.matches?.("[data-alert-watch-open]")) return;
    const address = new URL(window.location.href);
    ["watch_domain", "watch_device", "watch_client"].forEach((key) => address.searchParams.delete(key));
    window.history.replaceState(window.history.state, "", address);
    source.remove();
  });
  // Saving a destination swaps the whole Alerts panel, the button that opened
  // the dialog included. The dialog closes and forgets what was typed, and
  // focus goes to that button's replacement, which keeps its id.
  document.addEventListener("htmx:after:swap", (event) => {
    const ctx = event.detail?.ctx;
    const form = ctx?.sourceElement;
    if (!form?.matches?.("[data-alert-destination-form], [data-alert-watch-form]") || !ctx.response || ctx.response.status >= 400) return;
    const dialog = form.closest("dialog");
    const opener = dialog?.sableReturnFocus;
    if (dialog) dialog.sableReturnFocus = null;
    form.reset();
    dialog?.close();
    const fallback = form.matches("[data-alert-watch-form]") ? "alert-watch-add" : "alert-destination-add";
    document.getElementById(opener?.id || fallback)?.focus();
  });
  // Every other change on the Alerts panel swaps it too, the control that
  // made the change included. Focus goes to that control's replacement, which
  // keeps its id, or to Add Destination when it has none to go back to. A
  // removal takes its button with it, and focus would otherwise land on the
  // next Remove button, so it always goes to Add Destination. htmx disables a
  // form's submit button before this hears of the request, and some browsers
  // take focus off a disabled button at once, so the button that submitted
  // the form stands in for the focused control.
  document.addEventListener("htmx:before:request", (event) => {
    const ctx = event.detail?.ctx;
    const source = ctx?.sourceElement;
    if (!source?.closest?.("#alerts-panel") || source.hasAttribute("data-dialog-load")) return;
    const removal = source.matches("[data-alert-destination-remove], [data-alert-browser-remove], [data-alert-watch-remove]");
    const focused = document.activeElement?.closest?.("#alerts-panel") ? document.activeElement.id : "";
    const add = source.matches("[data-alert-watch-remove]") ? "alert-watch-add" : "alert-destination-add";
    ctx.sableAlertsFocus = {removal, add, id: removal ? add : focused || ctx.request?.submitter?.id || source.id};
  });
  document.addEventListener("htmx:after:swap", (event) => {
    const focus = event.detail?.ctx?.sableAlertsFocus;
    if (!focus || (!focus.removal && document.activeElement && document.activeElement !== document.body)) return;
    const replacement = document.getElementById(focus.id);
    replacement?.focus();
    if (!replacement || document.activeElement !== replacement) document.getElementById(focus.add)?.focus();
  });

  const UPDATE_CHECK_RETRY_MS = 2000;
  const MAX_UPDATE_CHECK_RETRIES = 8;
  let updateCheckRetries = 0;

  let notificationStackFrame = 0;
  const notificationLength = (value) => {
    const length = value.trim();
    if (length.endsWith("rem")) return Number.parseFloat(length) * Number.parseFloat(getComputedStyle(document.documentElement).fontSize);
    return Number.parseFloat(length) || 0;
  };
  const syncNotificationStack = () => {
    notificationStackFrame = 0;
    const stack = document.querySelector("[data-notification-stack]");
    if (!stack) return;
    const regions = [...stack.querySelectorAll(":scope > .toast-region")];
    if (!regions.length) {
      stack.style.removeProperty("--notification-collapsed-height");
      stack.style.removeProperty("--notification-expanded-height");
      return;
    }
    const gap = notificationLength(getComputedStyle(stack).getPropertyValue("--notification-gap"));
    const collapsedCardHeight = notificationLength(getComputedStyle(stack).getPropertyValue("--notification-collapsed-card-height"));
    const expandedHeights = regions.map((region) => {
      const card = region.querySelector(":scope > .toast");
      const style = getComputedStyle(card);
      const height = Math.max(collapsedCardHeight, card.scrollHeight + Number.parseFloat(style.borderTopWidth) + Number.parseFloat(style.borderBottomWidth));
      region.style.setProperty("--notification-expanded-card-height", `${height}px`);
      return height;
    });
    const frontCardHeight = expandedHeights.at(-1) || collapsedCardHeight;
    const frontCardLift = Math.max(0, frontCardHeight - collapsedCardHeight);
    let expandedOffset = 0;
    for (let index = regions.length - 1; index >= 0; index -= 1) {
      const region = regions[index];
      const depth = regions.length - 1 - index;
      const visibleDepth = Math.min(depth, 2);
      region.style.setProperty("--notification-depth", String(depth));
      const collapsedOffset = depth === 0 ? 0 : -(frontCardLift + visibleDepth * 10);
      region.style.setProperty("--notification-collapsed-offset", `${collapsedOffset}px`);
      region.style.setProperty("--notification-collapsed-scale", String(1 - visibleDepth * .03));
      region.style.setProperty("--notification-expanded-offset", `${expandedOffset * -1}px`);
      region.style.zIndex = String(index + 1);
      expandedOffset += expandedHeights[index] + gap;
    }
    stack.style.setProperty("--notification-collapsed-height", `${frontCardHeight + Math.min(regions.length - 1, 2) * 10}px`);
    stack.style.setProperty("--notification-expanded-height", `${expandedOffset - gap}px`);
  };
  function queueNotificationStackSync() {
    if (notificationStackFrame) return;
    notificationStackFrame = requestAnimationFrame(syncNotificationStack);
  }

  const mountNotificationRegion = (region) => {
    if (!region || region.hasAttribute("data-notification-local")) return region;
    // A toast from inside an open modal stays there; the page stack sits under
    // the modal's backdrop, where it would be blurred and unclickable.
    if (region.closest("dialog[open]")) {
      region.setAttribute("data-notification-local", "");
      return region;
    }
    const stack = document.querySelector("[data-notification-stack]");
    if (!stack) return region;
    if (region.parentElement !== stack) {
      const existing = region.id ? stack.querySelector(`#${CSS.escape(region.id)}`) : null;
      if (existing && existing !== region) existing.replaceWith(region);
      else stack.append(region);
    }
    queueNotificationStackSync();
    return region;
  };
  window.addEventListener("resize", queueNotificationStackSync);
  const notificationStack = document.querySelector("[data-notification-stack]");
  const setNotificationStackPaused = (paused) => {
    notificationStack?.querySelectorAll("[data-toast]").forEach((toast) => {
      toast.dispatchEvent(new CustomEvent(paused ? "notification:pause" : "notification:resume"));
    });
  };
  notificationStack?.addEventListener("pointerenter", () => setNotificationStackPaused(true));
  notificationStack?.addEventListener("pointerleave", () => {
    if (!notificationStack.matches(":focus-within")) setNotificationStackPaused(false);
  });
  notificationStack?.addEventListener("focusin", () => setNotificationStackPaused(true));
  notificationStack?.addEventListener("focusout", () => requestAnimationFrame(() => {
    if (!notificationStack.matches(":hover, :focus-within")) setNotificationStackPaused(false);
  }));

  const checkForUpdateNotification = async () => {
    const endpoint = document.body.dataset.updateCheckUrl;
    if (!endpoint) return;
    const session = document.body.dataset.updateSession || "local";
    const key = `sable-update-check:${session}`;
    try {
      if (sessionStorage.getItem(key)) return;
      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "X-CSRF-Token": document.body.dataset.updateSession || "" },
        credentials: "same-origin",
      });
      if (!response.ok) return;
      if (response.status === 202) {
        if (updateCheckRetries++ < MAX_UPDATE_CHECK_RETRIES) window.setTimeout(checkForUpdateNotification, UPDATE_CHECK_RETRY_MS);
        return;
      }
      sessionStorage.setItem(key, "checked");
      if (response.status === 204) return;
      const template = document.createElement("template");
      template.innerHTML = await response.text();
      const region = template.content.querySelector(".toast-region");
      if (!region) return;
      mountNotificationRegion(region);
      window.htmx?.process(region);
      initializeSwappedContent(region);
    } catch {
      // A release lookup must never interrupt console use.
    }
  };
  queueMicrotask(checkForUpdateNotification);

	// A split button runs the action picked last, and its chevron opens a menu
	// of every action. Picking one runs it: a menu item that is a form's own
	// submit button runs that form, and any other runs the matching action's
	// form. data-split-remember keeps the pick per user across pages.
	const SPLIT_MENU_WIDTH = 288;
	const setupSplitButton = (root) => {
	  if (root.dataset.splitReady === "true") return;
	  root.dataset.splitReady = "true";
	  const trigger = root.querySelector("[data-split-trigger]");
	  const menu = root.querySelector('[role="menu"]');
	  const items = () => [...menu.querySelectorAll("[data-split-option]")].filter((item) => !item.hidden);
	  const actions = [...root.querySelectorAll(":scope > [data-split-action]")];
	  const preferenceKey = root.dataset.splitRemember && `sable-${root.dataset.splitRemember}:${document.body.dataset.preferenceUser || ""}`;
	  const select = (choice) => {
		const offered = actions.filter((action) => !action.hasAttribute("data-split-unavailable"));
		const selected = offered.find((action) => action.dataset.splitAction === choice) || offered[0];
		actions.forEach((action) => { action.hidden = action !== selected; });
		menu.querySelectorAll("[data-split-option]").forEach((item) => {
		  item.setAttribute("aria-checked", String(item.dataset.splitOption === selected?.dataset.splitAction));
		});
		root.classList.toggle("single", offered.length < 2);
		root.hidden = !selected;
	  };
	  const remembered = () => {
		try {
		  return preferenceKey ? localStorage.getItem(preferenceKey) : null;
		} catch {
		  // Storage may be disabled; the first action remains the default.
		  return null;
		}
	  };
	  // A page that changes which actions are offered calls this again.
	  root.sableSelectSplit = (choice = remembered()) => select(choice);
	  select(remembered());
	  menu.addEventListener("click", (event) => {
		const option = event.target.closest("[data-split-option]");
		if (!option) return;
		select(option.dataset.splitOption);
		try {
		  if (preferenceKey) localStorage.setItem(preferenceKey, option.dataset.splitOption);
		} catch {
		  // The picked action still runs without storage.
		}
		if (option.type !== "submit") {
		  close();
		  actions.find((action) => action.dataset.splitAction === option.dataset.splitOption)?.querySelector("form")?.requestSubmit();
		}
	  });
	  const position = () => positionFloatingPopover(root, root, menu, SPLIT_MENU_WIDTH);
	  const close = () => {
		if (menu.matches(":popover-open")) menu.hidePopover();
	  };
	  // The menu shows through the native popover API, so it sets data-open from
	  // its toggle event below, but it closes on an outside press like the rest.
	  root.sableClosePopover = close;
	  const open = (last = false) => {
		menu.showPopover();
		position();
		(last ? items().at(-1) : items()[0])?.focus();
	  };
	  trigger.addEventListener("click", () => {
		if (menu.matches(":popover-open")) close(); else open();
	  });
	  trigger.addEventListener("keydown", (event) => {
		if (!["ArrowDown", "ArrowUp"].includes(event.key)) return;
		event.preventDefault();
		open(event.key === "ArrowUp");
	  });
	  menu.addEventListener("toggle", (event) => {
		const opened = event.newState === "open";
		trigger.setAttribute("aria-expanded", String(opened));
		if (opened) root.dataset.open = "true"; else root.removeAttribute("data-open");
	  });
	  menu.addEventListener("keydown", (event) => {
		if (event.key === "Escape" || event.key === "Tab") {
		  if (event.key === "Escape") event.preventDefault();
		  close();
		  trigger.focus();
		  return;
		}
		if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
		event.preventDefault();
		const list = items();
		const current = list.indexOf(document.activeElement);
		const index = event.key === "Home" ? 0 : event.key === "End" ? list.length - 1 : current + (event.key === "ArrowDown" ? 1 : -1);
		list[(index + list.length) % list.length]?.focus();
	  });
	  // Close before the shared confirmation captures its return-focus control.
	  menu.addEventListener("htmx:confirm", () => {
		close();
		trigger.focus();
	  });
	};
	window.addEventListener("resize", () => {
	  document.querySelectorAll('[data-split-button][data-open="true"]').forEach((root) => {
		positionFloatingPopover(root, root, root.querySelector('[role="menu"]'), SPLIT_MENU_WIDTH);
	  });
	});

	const setupToast = (toast) => {
	  if (toast.dataset.toastReady === "true") return;
	  toast.dataset.toastReady = "true";
	  const region = mountNotificationRegion(toast.closest(".toast-region"));

	  // A duration of zero means the toast carries an action and waits for the
	  // operator instead of counting itself down.
	  const persistent = toast.dataset.toastDuration === "0";
	  const duration = Number(toast.dataset.toastDuration) || 4500;
	  toast.style.setProperty("--toast-duration", `${duration}ms`);
	  let remaining = duration;
	  let startedAt = 0;
	  let timeoutID;
	  let paused = false;
	  const stackIsActive = () => region?.parentElement?.matches("[data-notification-stack]:hover, [data-notification-stack]:focus-within");

	  const remove = () => {
		toast.remove();
		if (region && !region.querySelector("[data-toast]")) region.remove();
		queueNotificationStackSync();
	  };
	  const dismiss = () => {
		if (toast.classList.contains("is-leaving")) return;
		window.clearTimeout(timeoutID);
		toast.classList.add("is-leaving");
		window.setTimeout(remove, 160);
	  };
	  const schedule = () => {
		if (persistent || paused) return;
		startedAt = Date.now();
		timeoutID = window.setTimeout(dismiss, remaining);
	  };
	  const pause = () => {
		if (persistent || paused) return;
		paused = true;
		remaining = Math.max(0, remaining - (Date.now() - startedAt));
		window.clearTimeout(timeoutID);
		toast.classList.add("is-paused");
	  };
	  const resume = () => {
		if (persistent || !paused || stackIsActive()) return;
		paused = false;
		toast.classList.remove("is-paused");
		schedule();
	  };

	  toast.querySelector("[data-toast-close]")?.addEventListener("click", dismiss);
	  toast.addEventListener("pointerenter", pause);
	  toast.addEventListener("pointerleave", resume);
	  toast.addEventListener("notification:pause", pause);
	  toast.addEventListener("notification:resume", resume);
	  if (stackIsActive()) {
		paused = true;
		toast.classList.add("is-paused");
	  } else {
		schedule();
	  }
	};

	const showCompletedUpdateToast = () => {
	  let updatedVersion;
	  try {
		updatedVersion = sessionStorage.getItem(UPDATE_COMPLETED_KEY);
		sessionStorage.removeItem(UPDATE_COMPLETED_KEY);
	  } catch {
		return;
	  }
	  if (!updatedVersion) return;
	  const template = document.querySelector("[data-update-completed-toast]");
	  if (template?.dataset.updateCompletedToast !== updatedVersion) return;
	  const region = template.content.firstElementChild?.cloneNode(true);
	  if (!region) return;
	  mountNotificationRegion(region);
	  setupToast(region.querySelector("[data-toast]"));
	};
	showCompletedUpdateToast();

	const syncDNSSECDenial = (select) => {
	  const section = select.closest("form")?.querySelector("[data-dnssec-nsec3]");
	  if (!section) return;
	  const shown = select.value === "nsec3";
	  section.hidden = !shown;
	  section.querySelectorAll("input, select, textarea").forEach((field) => { field.disabled = !shown; });
	};

	// applyTabTitle names the open tab in the browser tab. Tab switches happen
	// without a request, so the title the server rendered would otherwise go
	// stale the moment an operator moves between panels.
	const applyTabTitle = (root, label) => {
	  const base = root?.dataset.titleBase;
	  if (!base) return;
	  document.title = [label, base, APP_NAME].filter(Boolean).join(TITLE_SEPARATOR);
	};
	let tabSetSequence = 0;
	const connectTabSet = (root, tabs, panels, tabValue, panelValue) => {
	  const prefix = root.id || root.dataset.a11yTabPrefix || `sable-tabset-${++tabSetSequence}`;
	  root.dataset.a11yTabPrefix = prefix;
	  tabs.forEach((tab) => {
		const value = tab.dataset[tabValue];
		const panel = panels.find((candidate) => candidate.dataset[panelValue] === value);
		if (!value || !panel) return;
		if (!tab.id) tab.id = `${prefix}-tab-${value}`;
		if (!panel.id) panel.id = `${prefix}-panel-${value}`;
		tab.setAttribute("aria-controls", panel.id);
		panel.setAttribute("role", "tabpanel");
		panel.setAttribute("aria-labelledby", tab.id);
		panel.tabIndex = 0;
	  });
	};
	const tabFromKey = (tabs, current, event) => {
	  const enabled = tabs.filter((tab) => !tab.disabled && tab.getAttribute("aria-disabled") !== "true");
	  const index = enabled.indexOf(current);
	  if (index < 0) return null;
	  const vertical = current.closest("[role=tablist]")?.getAttribute("aria-orientation") === "vertical";
	  let offset = 0;
	  if (event.key === "Home") return enabled[0];
	  if (event.key === "End") return enabled.at(-1);
	  if ((!vertical && event.key === "ArrowRight") || (vertical && event.key === "ArrowDown")) offset = 1;
	  if ((!vertical && event.key === "ArrowLeft") || (vertical && event.key === "ArrowUp")) offset = -1;
	  if (!offset) return null;
	  return enabled[(index + offset + enabled.length) % enabled.length];
	};

	// Every tab set runs on this one engine: it links tabs to panels, follows
	// the arrow keys, and leaves what else a selection changes to onSelect. A
	// guard can hold a selection back, as the MCP grant check does.
	const setupTabSet = (root, tabs, panels, tabValue, panelValue, {guard = (tab, proceed) => proceed(), onSelect} = {}) => {
	  connectTabSet(root, tabs, panels, tabValue, panelValue);
	  const select = (value, {chosen = false, focus = false} = {}) => {
		const selected = tabs.find((tab) => tab.dataset[tabValue] === value && !tab.disabled);
		if (!selected) return;
		tabs.forEach((tab) => {
		  const active = tab === selected;
		  tab.classList.toggle("active", active);
		  tab.setAttribute("aria-selected", String(active));
		  tab.tabIndex = active ? 0 : -1;
		});
		panels.forEach((panel) => { panel.hidden = panel.dataset[panelValue] !== value; });
		onSelect?.(value, selected, chosen);
		if (focus) selected.focus();
	  };
	  tabs.forEach((tab) => {
		tab.addEventListener("click", () => guard(tab, () => select(tab.dataset[tabValue], {chosen: true})));
		tab.addEventListener("keydown", (event) => {
		  const next = tabFromKey(tabs, tab, event);
		  if (!next) return;
		  event.preventDefault();
		  guard(next, () => select(next.dataset[tabValue], {chosen: true, focus: true}));
		});
	  });
	  return select;
	};

	const setupIsotopeTabs = (root) => {
	  if (!root || root.dataset.isotopeTabsReady === "true") return;
	  root.dataset.isotopeTabsReady = "true";
	  const tabs = [...root.querySelectorAll(":scope > [role=tablist] [data-isotope-tab]")];
	  const panels = [...root.querySelectorAll(":scope > [data-isotope-panel], :scope > form > [data-isotope-panel]")];
	  const select = setupTabSet(root, tabs, panels, "isotopeTab", "isotopePanel", {
		onSelect: (value, selected, chosen) => {
		  root.dataset.activeTab = value;
		  applyTabTitle(root, selected.dataset.tabTitle);
		  if (!chosen) return;
		  const url = new URL(window.location.href);
		  const parameter = root.dataset.tabParam || "tab";
		  if (value === tabs.find((tab) => !tab.disabled)?.dataset.isotopeTab) url.searchParams.delete(parameter);
		  else url.searchParams.set(parameter, value);
		  window.history.replaceState(window.history.state, "", url);
		},
	  });
	  select(root.dataset.activeTab || tabs.find((tab) => !tab.disabled)?.dataset.isotopeTab);
	};

	// Blocking's tabs stand for sidebar destinations, so a choice also moves the
	// sidebar highlight and the address.
	const setupBlockingTabs = (root) => {
	  if (!root || root.dataset.blockingTabsReady === "true") return;
	  root.dataset.blockingTabsReady = "true";
	  const tabs = [...root.querySelectorAll("[data-blocking-tab]")];
	  const panels = [...root.querySelectorAll("[data-blocking-panel]")];
	  setupTabSet(root, tabs, panels, "blockingTab", "blockingPanel", {
		onSelect: (value, selected) => {
		  document.querySelectorAll('.sidebar a[href^="/blocked?tab="]').forEach((link) => {
			const allowedNavigation = link.getAttribute("href").includes("tab=allowed");
			link.classList.toggle("active", allowedNavigation === (value === "allowed"));
		  });
		  window.history.replaceState(null, "", value === "lists" ? "/blocked" : `/blocked?tab=${value}`);
		  applyTabTitle(root, selected.dataset.tabTitle);
		},
	  });
	};

	const setupCatalogTabs = (root) => {
	  if (!root || root.dataset.catalogTabsReady === "true") return;
	  root.dataset.catalogTabsReady = "true";
	  setupTabSet(root, [...root.querySelectorAll("[data-catalog-tab]")], [...root.querySelectorAll("[data-catalog-panel]")], "catalogTab", "catalogPanel");
	};

	const setupDNSProviderFields = (root) => {
	  if (!root || root.dataset.dnsProviderReady === "true") return;
	  root.dataset.dnsProviderReady = "true";
	  const provider = root.querySelector("[data-acme-provider]");
	  const initialProvider = provider?.value || "";
	  const syncProvider = () => {
		root.querySelectorAll("[data-acme-credentials]").forEach((fields) => {
		  fields.hidden = fields.dataset.acmeCredentials !== provider?.value;
		});
		const card = root.matches("[data-acme-provider-selected]") ? root : root.querySelector("[data-acme-provider-selected]");
		if (card) card.dataset.acmeProviderSelected = provider?.value || "";
		const badge = root.querySelector(".acme-provider-card > header .badge, :scope > header .badge, :scope > summary .status-badge");
		if (badge && provider?.value !== initialProvider) {
		  badge.classList.remove("success");
		  badge.textContent = "Credentials required";
		}
	  };
	  provider?.addEventListener("change", syncProvider);
	  syncProvider();
	};

	const setupCertificateSettings = (root) => {
	  if (!root || root.dataset.certificateReady === "true") return;
	  root.dataset.certificateReady = "true";
	  const modeInputs = [...root.querySelectorAll('input[name="certificate_mode"]')];
	  const manual = root.querySelector("[data-certificate-manual]");
	  const acme = root.querySelector("[data-certificate-acme]");
	  const syncMode = () => {
		const managed = modeInputs.find((input) => input.checked)?.value === "acme";
		if (manual) manual.hidden = managed;
		if (acme) acme.hidden = !managed;
		modeInputs.forEach((input) => input.closest("label")?.classList.toggle("active", input.checked));
	  };
	  modeInputs.forEach((input) => input.addEventListener("change", syncMode));
	  syncMode();
	  const providerRoots = [...root.querySelectorAll("[data-acme-provider-root]")];
	  (providerRoots.length ? providerRoots : [root]).forEach(setupDNSProviderFields);
	};

	const setupDynamicDNSPublishers = (root) => {
	  if (!root || root.dataset.dynamicDNSReady === "true") return;
	  root.dataset.dynamicDNSReady = "true";
	  const publishers = root.querySelector("[data-dynamic-dns-publishers]");
	  const publisherTemplate = root.querySelector("[data-dynamic-dns-publisher-template]");
	  if (!publishers || !publisherTemplate) return;
	  const addProviderMenu = root.querySelector("[data-dynamic-dns-add-provider-menu]");
	  const providerLabels = {
		cloudflare: "Cloudflare",
		porkbun: "Porkbun",
		namecheap: "Namecheap",
		godaddy: "GoDaddy",
		digitalocean: "DigitalOcean",
		hetzner: "Hetzner",
		route53: "Amazon Route 53",
		ovh: "OVHcloud",
		rfc2136: "RFC 2136",
	  };
	  const nextIndex = (selector, attribute) => Math.max(-1, ...[...root.querySelectorAll(selector)].map((entry) => Number(entry.getAttribute(attribute)) || 0)) + 1;
	  const positionAddProviderMenu = () => {
		if (!addProviderMenu?.open) return;
		const trigger = addProviderMenu.querySelector(":scope > summary");
		const options = addProviderMenu.querySelector(":scope > div");
		const boundary = addProviderMenu.closest(".isotope-dialog-body")?.getBoundingClientRect();
		if (!trigger || !options) return;
		const triggerRect = trigger.getBoundingClientRect();
		const top = Math.max(0, boundary?.top || 0);
		const bottom = Math.min(window.innerHeight, boundary?.bottom || window.innerHeight);
		const spaceAbove = triggerRect.top - top;
		const spaceBelow = bottom - triggerRect.bottom;
		const wanted = Math.min(options.scrollHeight, window.innerHeight * .5);
		const side = spaceBelow < wanted && spaceAbove > spaceBelow ? "top" : "bottom";
		addProviderMenu.dataset.side = side;
		options.style.maxHeight = `${Math.max(120, Math.floor((side === "top" ? spaceAbove : spaceBelow) - 6))}px`;
		options.scrollTop = 0;
	  };
	  addProviderMenu?.addEventListener("toggle", positionAddProviderMenu);
	  const appendTemplate = (container, template, replacements) => {
		const fragment = document.createElement("template");
		let html = template.innerHTML;
		Object.entries(replacements).forEach(([key, value]) => { html = html.replaceAll(key, String(value)); });
		fragment.innerHTML = html;
		const inserted = fragment.content.firstElementChild;
		if (!inserted) return null;
		container.append(inserted);
		window.htmx?.process(inserted);
		initializeSwappedContent(inserted);
		inserted.querySelectorAll("[data-acme-provider-root]").forEach(setupDNSProviderFields);
		return inserted;
	  };
	  const refreshLabels = () => {
		const entries = [...publishers.querySelectorAll(":scope > [data-dynamic-dns-publisher]")];
		entries.forEach((publisher) => {
		  const zones = [...publisher.querySelectorAll(":scope > .dynamic-dns-publisher-body > [data-dynamic-dns-zones] > [data-dynamic-dns-zone]")];
		  const provider = publisher.querySelector("[data-acme-provider]");
		  const providerName = providerLabels[provider?.value] || provider?.value || "Choose a provider";
		  const label = publisher.querySelector("[data-dynamic-dns-publisher-label]");
		  if (label) label.textContent = providerName;
		  const hostCount = zones.reduce((count, zone) => count + (zone.querySelector('textarea[name$="_names"]')?.value || "").split("\n").filter((name) => name.trim()).length, 0);
		  const overview = publisher.querySelector("[data-dynamic-dns-publisher-overview]");
		  if (overview) overview.textContent = `${zones.length} ${zones.length === 1 ? "zone" : "zones"} · ${hostCount} ${hostCount === 1 ? "host" : "hosts"}`;
		  zones.forEach((zone) => {
			const zoneName = zone.querySelector('input[name$="_zone"]')?.value.trim();
			const zoneLabel = zone.querySelector("[data-dynamic-dns-zone-label]");
			if (zoneLabel) zoneLabel.textContent = zoneName || "New zone";
			const zoneHosts = (zone.querySelector('textarea[name$="_names"]')?.value || "").split("\n").filter((name) => name.trim()).length;
			const ipv4 = zone.querySelector('input[name$="_publish_ipv4"]')?.checked;
			const ipv6 = zone.querySelector('input[name$="_publish_ipv6"]')?.checked;
			const types = ipv4 && ipv6 ? "A, AAAA" : (ipv6 ? "AAAA" : "A");
			const zoneOverview = zone.querySelector("[data-dynamic-dns-zone-overview]");
			if (zoneOverview) zoneOverview.textContent = `${zoneHosts} ${zoneHosts === 1 ? "host" : "hosts"} · ${types}`;
			const zoneRemove = zone.querySelector("[data-dynamic-dns-remove-zone]");
			if (zoneRemove) zoneRemove.hidden = zones.length === 1;
		  });
		});
		const empty = root.querySelector("[data-dynamic-dns-publishers-empty]");
		if (entries.length === 0 && !empty) {
		  const message = document.createElement("p");
		  message.className = "dynamic-dns-publishers-empty";
		  message.dataset.dynamicDnsPublishersEmpty = "";
		  message.textContent = "No providers added yet.";
		  publishers.append(message);
		} else if (entries.length > 0) {
		  empty?.remove();
		}
		const configuredProviders = new Set(entries.map((publisher) => publisher.querySelector("[data-acme-provider]")?.value).filter(Boolean));
		root.querySelectorAll("[data-dynamic-dns-add-publisher]").forEach((option) => {
		  option.disabled = configuredProviders.has(option.dataset.provider);
		});
		const ttl = root.querySelector("[data-dynamic-dns-ttl]");
		const ttlHint = root.querySelector("[data-dynamic-dns-ttl-hint]");
		if (ttl) {
		  const minimum = [...configuredProviders].some((provider) => provider === "godaddy" || provider === "porkbun") ? 600 : 60;
		  const maximum = configuredProviders.has("namecheap") ? 60000 : 86400;
		  ttl.min = String(minimum);
		  ttl.max = String(maximum);
		  if (ttlHint) ttlHint.textContent = `Applied to every published record. Selected providers allow ${minimum}–${maximum.toLocaleString()} seconds.`;
		}
	  };
	  root.addEventListener("click", (event) => {
		const addPublisher = event.target.closest("[data-dynamic-dns-add-publisher]");
		if (addPublisher) {
		  const provider = addPublisher.dataset.provider;
		  if (!provider || addPublisher.disabled) return;
		  const publisherIndex = nextIndex("[data-dynamic-dns-publisher]", "data-publisher-index");
		  const publisher = appendTemplate(publishers, publisherTemplate, {"__PUBLISHER__": publisherIndex, "__PROVIDER__": provider});
		  addPublisher.closest("[data-dynamic-dns-add-provider-menu]")?.removeAttribute("open");
		  refreshLabels();
		  publisher?.querySelector('.acme-credential-fields:not([hidden]) input, .acme-credential-fields:not([hidden]) select')?.focus();
		  return;
		}
		const removePublisher = event.target.closest("[data-dynamic-dns-remove-publisher]");
		if (removePublisher) {
		  removePublisher.closest("[data-dynamic-dns-publisher]")?.remove();
		  refreshLabels();
		  return;
		}
		const addZone = event.target.closest("[data-dynamic-dns-add-zone]");
		if (addZone) {
		  const publisher = addZone.closest("[data-dynamic-dns-publisher]");
		  const zones = publisher?.querySelector("[data-dynamic-dns-zones]");
		  const template = publisher?.querySelector("[data-dynamic-dns-zone-template]");
		  if (!publisher || !zones || !template) return;
		  const zoneIndex = nextIndex(`[data-publisher-index="${publisher.dataset.publisherIndex}"] [data-dynamic-dns-zone]`, "data-zone-index");
		  const zone = appendTemplate(zones, template, {"__ZONE__": zoneIndex});
		  refreshLabels();
		  zone?.querySelector("input")?.focus();
		  return;
		}
		const removeZone = event.target.closest("[data-dynamic-dns-remove-zone]");
		if (removeZone) {
		  removeZone.closest("[data-dynamic-dns-zone]")?.remove();
		  refreshLabels();
		}
	  });
	  root.addEventListener("change", refreshLabels);
	  root.addEventListener("input", refreshLabels);
	  refreshLabels();
	};

	// The UniFi setup wizard runs server-side because each step needs live data
	// from the controller. These handlers only cover what does not need a round
	// trip: which credential fields are relevant, and the sample name a template
	// produces.
	const setupUniFiAuthModes = (root) => {
	  if (!root || root.dataset.unifiAuthReady === "true") return;
	  root.dataset.unifiAuthReady = "true";
	  const form = root.closest("form") || root;
	  const modes = [...root.querySelectorAll("[data-unifi-auth]")];
	  const syncMode = () => {
		const mode = modes.find((input) => input.checked)?.value || "api-key";
		modes.forEach((input) => input.closest("label")?.classList.toggle("active", input.checked));
		form.querySelectorAll("[data-unifi-auth-panel]").forEach((panel) => {
		  panel.hidden = panel.dataset.unifiAuthPanel !== mode;
		});
	  };
	  modes.forEach((input) => input.addEventListener("change", syncMode));
	  syncMode();
	};

	const setupUniFiZoneRows = (root) => {
	  if (!root || root.dataset.unifiZoneRowsReady === "true") return;
	  root.dataset.unifiZoneRowsReady = "true";
	  root.querySelectorAll("[data-unifi-zone-row]").forEach((row) => {
		const zone = row.querySelector("[data-unifi-zone]");
		const template = row.querySelector("[data-unifi-template]");
		const preview = row.querySelector(".unifi-zone-preview");
		const network = row.querySelector('input[name^="network_name_"]')?.value || "";
		const slug = (value) => value.toLowerCase().replace(/['\u2018\u2019]/g, "").replace(/[\s_.]+/g, "-").replace(/[^a-z0-9-]/g, "").replace(/-+/g, "-").replace(/^-|-$/g, "");
		const syncPreview = () => {
		  const zoneName = zone?.value.trim().replace(/^\.+|\.+$/g, "").toLowerCase() || "";
		  if (!preview || !zoneName) return;
		  const parts = template?.value === "{{host}}.{{zone}}"
			? ["macbook-pro", zoneName]
			: ["macbook-pro", slug(network), zoneName].filter(Boolean);
		  preview.innerHTML = "";
		  preview.append("Example: ");
		  const code = document.createElement("code");
		  code.textContent = parts.join(".");
		  preview.append(code);
		};
		zone?.addEventListener("input", syncPreview);
		template?.addEventListener("change", syncPreview);
		syncPreview();
	  });
	};

	const setupClusterOnboarding = (root) => {
	  if (!root || root.dataset.clusterOnboardingReady === "true") return;
	  root.dataset.clusterOnboardingReady = "true";
	  let step = Number(root.dataset.initialStep) === 2 ? 2 : 1;
	  const panels = [...root.querySelectorAll("[data-cluster-wizard-panel]")];
	  const progressSteps = [...root.querySelectorAll(".cluster-wizard-progress > div")];
	  const next = root.querySelector("[data-cluster-wizard-next]");
	  const back = root.querySelector("[data-cluster-wizard-back]");
	  const cancel = root.querySelector("[data-cluster-wizard-cancel]");
	  const submit = root.querySelector("[data-cluster-wizard-submit]");
	  const sources = [...root.querySelectorAll('input[name="certificate_source"]')];
	  const provider = root.querySelector("[data-acme-provider]");
	  const advertisedURL = root.querySelector("[data-https-url]");
	  const validateAdvertisedURL = () => {
		if (!advertisedURL) return;
		const value = advertisedURL.value.trim();
		let message = "";
		if (value !== "") {
		  try {
			const parsed = new URL(value);
			if (parsed.protocol !== "https:" || !parsed.host || parsed.username || parsed.password || parsed.search || parsed.hash) {
			  message = "Enter an absolute HTTPS URL without credentials, query, or fragment.";
			}
		  } catch {
			message = "Enter an absolute HTTPS URL such as https://dns-1.example.com:5443.";
		  }
		}
		advertisedURL.setCustomValidity(message);
	  };
	  const syncCertificate = () => {
		const source = sources.find((input) => input.checked)?.value || "external";
        if (source === "generated" && root.dataset.existingClusterCa === "true") {
          root.setAttribute("hx-confirm", "Replace this node’s private CA and HTTPS certificate? Existing enrollment tokens and member trust may stop working, and replicas may need to re-enroll. Sable must restart. Previous certificate files will be kept for recovery.");
        } else {
          root.removeAttribute("hx-confirm");
        }

		root.querySelectorAll("[data-cluster-certificate-panel]").forEach((panel) => {
		  panel.hidden = panel.dataset.clusterCertificatePanel !== source;
		});
		sources.forEach((input) => input.closest("label")?.classList.toggle("active", input.checked));
		root.querySelectorAll("[data-acme-credentials]").forEach((fields) => {
		  fields.hidden = source !== "acme" || fields.dataset.acmeCredentials !== provider?.value;
		});
		const requiredNames = source === "acme"
		  ? ["https_listen", "acme_email", "acme_domains", "acme_dns_provider", "acme_storage_dir"]
		  : source === "generated"
			? ["generated_https_listen", "generated_valid_days", "generated_storage_dir"]
		  : source === "import"
			? ["import_https_listen", "manual_import_storage_dir", "manual_certificate_pem", "manual_private_key_pem"]
			: [];
		root.querySelectorAll("[data-cluster-certificate-panel] [name]").forEach((input) => {
		  input.required = requiredNames.includes(input.name);
		});
	  };
	  const syncStep = () => {
		panels.forEach((panel) => { panel.hidden = Number(panel.dataset.clusterWizardPanel) !== step; });
		progressSteps.forEach((item, index) => {
		  const itemStep = index + 1;
		  item.classList.toggle("current", itemStep === step);
		  item.classList.toggle("complete", itemStep < step);
		  const marker = item.querySelector("span");
		  if (marker && itemStep <= 2) marker.textContent = itemStep < step ? "✓" : String(itemStep);
		});
		if (next) next.hidden = step !== 1;
		if (submit) submit.hidden = step !== 2;
		if (back) back.hidden = step !== 2;
		if (cancel) cancel.hidden = step !== 1;
		root.querySelector(".isotope-dialog-body")?.scrollTo({top: 0});
	  };
	  const validateStep = () => {
		const panel = panels.find((candidate) => Number(candidate.dataset.clusterWizardPanel) === step);
		const invalid = [...(panel?.querySelectorAll("input, select, textarea") || [])].find((input) => !input.checkValidity());
		if (!invalid) return true;
		if (invalid.closest("details")) invalid.closest("details").open = true;
		invalid.reportValidity();
		return false;
	  };
	  next?.addEventListener("click", () => {
		if (!validateStep()) return;
		step = 2;
		syncStep();
	  });
	  back?.addEventListener("click", () => {
		step = 1;
		syncStep();
	  });
	  sources.forEach((input) => input.addEventListener("change", syncCertificate));
	  provider?.addEventListener("change", syncCertificate);
	  advertisedURL?.addEventListener("input", validateAdvertisedURL);
	  advertisedURL?.addEventListener("change", validateAdvertisedURL);
	  validateAdvertisedURL();
	  syncCertificate();
	  syncStep();
	};

	// Shared confirmation dialog. htmx actions reach it through hx-confirm, and
	// managed restart and passkey actions call it directly for their own requests.
	const confirmAction = (question, options = {}) =>
	  new Promise((resolve) => {
		const returnFocus = document.activeElement;
		const dialog = document.createElement("dialog");
		dialog.className = "custom-server-dialog confirmation-dialog";
		dialog.setAttribute("aria-labelledby", "sable-confirm-title");
		dialog.setAttribute("aria-describedby", "sable-confirm-description");
		dialog.innerHTML = `<div class="dialog-header"><h2 id="sable-confirm-title"></h2><p id="sable-confirm-description"></p></div><footer class="dialog-footer"><button class="button outline" type="button" data-confirm-cancel>Cancel</button><button class="button" type="button" data-confirm-accept></button></footer>`;
		dialog.querySelector("h2").textContent = options.title || "Confirm action";
		dialog.querySelector("p").textContent = question;
		if (options.cancel) dialog.querySelector("[data-confirm-cancel]").textContent = options.cancel;
		// A warning leads with an amber triangle, the same one the console's
		// notes use.
		if (options.icon === "warning") {
		  const icon = document.createElement("span");
		  icon.className = "confirmation-icon warning";
		  icon.setAttribute("aria-hidden", "true");
		  icon.innerHTML = `<svg class="nav-icon icon-alert-triangle" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.7 18-8-14a2 2 0 0 0-3.4 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3z"></path><path d="M12 9v4M12 17h.01"></path></svg>`;
		  dialog.querySelector(".dialog-header").prepend(icon);
		}
		const accept = dialog.querySelector("[data-confirm-accept]");
		// Red is reserved for actions that destroy or interrupt something.
		if (options.tone !== "neutral") accept.classList.add("destructive");
		accept.textContent = options.action || "Continue";
		let accepted = false;
		dialog.addEventListener("close", () => {
		  dialog.remove();
		  if (returnFocus?.isConnected) returnFocus.focus();
		  resolve(accepted);
		}, {once: true});
		dialog.querySelector("[data-confirm-cancel]").addEventListener("click", () => dialog.close());
		accept.addEventListener("click", () => {
		  accepted = true;
		  dialog.close();
		});
		// Inside the page's frame, so it lays out by the page's width like
		// every other dialog, on the right page in book mode.
		(document.querySelector(".app-frame") || document.body).append(dialog);
		dialog.showModal();
		dialog.querySelector("[data-confirm-cancel]").focus();
	  });

	window.sableConfirmAction = confirmAction;

	// Keep even a cached release lookup visible long enough to acknowledge it,
	// without slowing the server or adding delay to an already slow request.
	document.body.addEventListener("htmx:before:request", (event) => {
	  const ctx = event.detail?.ctx;
	  const form = ctx?.sourceElement?.closest?.("[data-update-check]");
	  if (!form) return;
	  form.setAttribute("aria-busy", "true");
	  const requestFetch = ctx.fetch;
	  ctx.fetch = async (...args) => {
		const startedAt = performance.now();
		try {
		  return await requestFetch(...args);
		} finally {
		  const remaining = MINIMUM_UPDATE_CHECK_MS - (performance.now() - startedAt);
		  if (remaining > 0) await new Promise((resolve) => window.setTimeout(resolve, remaining));
		}
	  };
	});
	document.body.addEventListener("htmx:finally:request", (event) => {
	  event.detail?.ctx?.sourceElement?.closest?.("[data-update-check]")?.removeAttribute("aria-busy");
	});

	const setupManagedRestart = (root) => {
	  if (!root || root.dataset.sableRestartReady === "true") return;
	  root.dataset.sableRestartReady = "true";
	  const button = root.querySelector("[data-sable-restart-button]");
	  const buttonLabel = button?.querySelector("span");
	  const status = root.querySelector("[data-restart-status]");
	  const exit = root.querySelector("[data-restart-exit]");
	  const continueURL = root.dataset.continueUrl || window.location.href;
	  const sleep = (milliseconds) => new Promise((resolve) => window.setTimeout(resolve, milliseconds));
	  let previousInstance = "";
	  const fetchHealth = async () => {
		const controller = new AbortController();
		const timeout = window.setTimeout(() => controller.abort(), 2500);
		try {
		  return await fetch(root.dataset.healthUrl, {cache: "no-store", signal: controller.signal});
		} finally {
		  window.clearTimeout(timeout);
		}
	  };

	  const showFailure = (message) => {
		root.classList.remove("is-restarting");
		if (status) status.textContent = message;
		if (button) button.disabled = false;
		if (buttonLabel) buttonLabel.textContent = "Check Again";
	  };

	  const continueAfterRestart = () => {
		if (root.dataset.updatedVersion) {
		  try {
			sessionStorage.setItem(UPDATE_COMPLETED_KEY, root.dataset.updatedVersion);
		  } catch {
			// A confirmation must never prevent returning to the console.
		  }
		}
		if (status) status.textContent = "Sable is back online. Reloading…";
		window.location.assign(continueURL);
	  };

	  const waitForSable = async () => {
		const deadline = Date.now() + 120000;
		let stopped = false;
		while (Date.now() < deadline) {
		  try {
			const response = await fetchHealth();
			if (response.ok) {
			  const health = await response.json();
			  if (health.instance_id && health.instance_id !== previousInstance) {
				continueAfterRestart();
				return;
			  }
			  if (stopped && !health.instance_id) {
				continueAfterRestart();
				return;
			  }
			}
		  } catch {
			stopped = true;
			if (status) status.textContent = "Sable has stopped. Waiting for the service manager to bring it back online…";
		  }
		  await sleep(1000);
		}
		showFailure("Sable has not come back online. Check the Docker or service restart policy, then try again.");
	  };

	  // An installed update also finishes when Sable is restarted another way,
	  // such as by its service manager. The page notices the new process and
	  // reloads to run the new console, unless a rolling update on the page is
	  // still running and will reload it at the end.
	  if (root.dataset.updatedVersion) {
		(async () => {
		  let loaded = "";
		  while (root.isConnected && !previousInstance) {
			try {
			  const response = await fetchHealth();
			  const health = response.ok ? await response.json() : {};
			  if (!loaded) {
				loaded = health.instance_id || "";
			  } else if (health.instance_id && health.instance_id !== loaded && !previousInstance &&
				!document.querySelector('#cluster-updates[data-rollout-active="true"]')) {
				continueAfterRestart();
				return;
			  }
			} catch {
			  // Sable is restarting; keep asking until it answers.
			}
			await sleep(5000);
		  }
		})();
	  }

	  button?.addEventListener("click", async () => {
		if (!previousInstance && root.dataset.restartConfirm) {
		  const accepted = await confirmAction(root.dataset.restartConfirm, {
			title: root.dataset.restartConfirmTitle || "Restart Sable?",
			action: root.dataset.restartConfirmAction || "Restart",
		  });
		  if (!accepted) return;
		}
		if (previousInstance) {
		  button.disabled = true;
		  root.classList.add("is-restarting");
		  if (buttonLabel) buttonLabel.textContent = "Checking…";
		  await waitForSable();
		  return;
		}
		button.disabled = true;
		exit?.setAttribute("aria-disabled", "true");
		root.classList.add("is-restarting");
		if (buttonLabel) buttonLabel.textContent = "Restarting…";
		if (status) status.textContent = "Finishing active requests and shutting down cleanly…";
		try {
		  const health = await fetchHealth();
		  if (!health.ok) throw new Error("Sable health check failed before restart.");
		  const current = await health.json();
		  previousInstance = current.instance_id || "unknown";
		  const response = await fetch(root.dataset.restartUrl, {
			method: "POST",
			cache: "no-store",
			headers: {"Accept": "application/json", "X-CSRF-Token": root.dataset.csrfToken || ""},
		  });
		  const result = await response.json().catch(() => ({}));
		  if (!response.ok) {
			previousInstance = "";
			throw new Error(result.error || `Restart request failed (${response.status})`);
		  }
		  previousInstance = result.instance_id || previousInstance;
		  await waitForSable();
		} catch (error) {
		  if (previousInstance) {
			await waitForSable();
		  } else {
			showFailure(error?.message || "Sable could not start a controlled restart.");
		  }
		}
	  });
	};

	const setupDialogTabs = (root) => {
	  if (!root?.matches?.("[data-dialog-tabs]") || root.dataset.dialogTabsReady === "true") return;
	  root.dataset.dialogTabsReady = "true";
	  // A panel may hold a tab set of its own; each set takes only its tabs.
	  const own = (element) => element.closest("[data-dialog-tabs]") === root;
	  const tabs = [...root.querySelectorAll("[data-dialog-tab]")].filter(own);
	  const panels = [...root.querySelectorAll("[data-dialog-panel]")].filter(own);
	  const select = setupTabSet(root, tabs, panels, "dialogTab", "dialogPanel", {
		guard: (tab, proceed) => mcpGrantGuard(tab, proceed),
		onSelect: (value) => {
		  root.querySelectorAll("[data-dialog-save]").forEach((button) => { button.hidden = button.dataset.dialogSave !== value; });
		  panels.find((panel) => panel.dataset.dialogPanel === value)?.dispatchEvent(new Event("dialogTabShown", {bubbles: true}));
		},
	  });
	  root.sableResetDialogTabs = () => select(tabs[0]?.dataset.dialogTab);
	  root.sableSelectDialogTab = (value, focus = false) => select(value, {focus});
	  root.querySelectorAll("form").forEach((form) => {
		form.addEventListener("invalid", (event) => {
		  const panel = event.target.closest?.("[data-dialog-panel]");
		  if (panel?.dataset.dialogPanel) select(panel.dataset.dialogPanel);
		}, true);
	  });
	  root.sableResetDialogTabs();
	};

	const setupClusterTLSAccordion = (root) => {
	  if (!root || root.dataset.clusterTlsReady === "true") return;
	  root.dataset.clusterTlsReady = "true";
	  const scope = root.closest(".cluster-settings-dialog") || root;
	  const choices = [...root.querySelectorAll("[data-cluster-tls-option]")];
	  let scheduled = false;
	  const sync = () => {
		scheduled = false;
		let selected = choices.find((choice) => choice.open);
		if (!selected) {
		  selected = choices[0];
		  if (selected) selected.open = true;
		}
		choices.forEach((choice) => {
		  if (choice !== selected && choice.open) choice.open = false;
		});
		const value = selected?.dataset.clusterTlsOption || "generate";
		scope.querySelectorAll("[data-cluster-tls-action]").forEach((action) => {
		  action.hidden = action.dataset.clusterTlsAction !== value;
		});
	  };
	  choices.forEach((choice) => choice.addEventListener("toggle", () => {
		if (scheduled) return;
		scheduled = true;
		queueMicrotask(sync);
	  }));
	  sync();
	};

	// syncZoneCreateType shows the Create Zone fields the picked type uses and
	// disables the rest, so a hidden field is never submitted.
	const syncZoneCreateType = (form) => {
	  const picked = form?.querySelector("[data-zone-create-type]:checked");
	  if (!picked) return;
	  const type = picked.value;
	  const sectionsByType = {
		primary: ["tsig"],
		secondary: ["transfer", "tsig"],
		stub: ["transfer", "resolution", "tsig"],
		forwarder: ["forwarder", "resolution"],
		alias: ["alias"],
		catalog: ["tsig"],
		secondary_catalog: ["transfer", "tsig"],
	  };
	  const active = sectionsByType[type] || [];
	  form.querySelectorAll("[data-zone-create-options]").forEach((section) => {
		const shown = active.includes(section.dataset.zoneCreateOptions);
		section.hidden = !shown;
		section.querySelectorAll("input, textarea, select").forEach((field) => { field.disabled = !shown; });
	  });
	  const primaryProtocol = form.querySelector("[data-zone-primary-protocol]");
	  const stubProtocol = primaryProtocol?.querySelector("[data-stub-protocol]");
	  if (stubProtocol) stubProtocol.disabled = type !== "stub";
	  if (primaryProtocol && type === "stub" && primaryProtocol.value === "tcp") primaryProtocol.value = "udp";
	  if (primaryProtocol && (type === "secondary" || type === "secondary_catalog") && primaryProtocol.value === "udp") primaryProtocol.value = "tcp";
	  // The help line describes the picked type, and More takes the name of a
	  // less common type once it is picked, so the bar always shows the choice.
	  const description = form.querySelector("[data-zone-type-description]");
	  if (description) description.textContent = picked.dataset.description || "";
	  const more = form.querySelector("[data-zone-type-more]");
	  const moreLabel = form.querySelector("[data-zone-type-more-label]");
	  if (moreLabel) moreLabel.textContent = more?.contains(picked) ? picked.dataset.title : "More";
	  toggleZoneTypeMore(form, false);
	};

	const toggleZoneTypeMore = (form, open) => {
	  const panel = form?.querySelector("[data-zone-type-more]");
	  const toggle = form?.querySelector("[data-zone-type-more-toggle]");
	  if (!panel || !toggle) return;
	  panel.hidden = !open;
	  toggle.setAttribute("aria-expanded", String(open));
	};

	// zoneNameProblem says what is wrong with a zone name before the server has
	// to, including a zone that already exists on this page's list.
	const zoneNameProblem = (form, raw) => {
	  const value = raw.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
	  if (!value) return "Enter the domain this zone answers for.";
	  if (/^[a-z][a-z0-9+.-]*:\/\//.test(value) || value.includes("/")) return "Enter just the domain, without a scheme or path.";
	  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value) || value.includes(":")) return "Enter a domain, not an IP address. Reverse zones end in in-addr.arpa or ip6.arpa.";
	  if (!/^[\p{L}\p{N}-]+(\.[\p{L}\p{N}-]+)*$/u.test(value)) return "Use letters, numbers, and hyphens, with dots between labels.";
	  if (value.split(".").some((label) => label.length > 63)) return "Each label between dots can be at most 63 characters.";
	  const existing = form.closest("#zones-content")?.querySelector(`[data-zone-row][data-zone-name="${CSS.escape(value)}"]`);
	  if (existing) return `A zone named ${value} already exists.`;
	  return "";
	};

	const setupCreateZoneForm = (form) => {
	  if (form.dataset.zoneCreateReady === "true") return;
	  form.dataset.zoneCreateReady = "true";
	  const name = form.querySelector("[data-zone-create-name]");
	  const error = form.querySelector("[data-zone-create-name-error]");
	  const validate = (show) => {
		const message = zoneNameProblem(form, name.value);
		name.setCustomValidity(message);
		name.toggleAttribute("aria-invalid", Boolean(message) && show);
		error.textContent = message;
		error.hidden = !message || !show;
	  };
	  name.addEventListener("input", () => validate(!error.hidden));
	  name.addEventListener("blur", () => { if (name.value.trim()) validate(true); });
	  name.addEventListener("invalid", () => validate(true));
	  form.querySelector("[data-zone-type-more-toggle]")?.addEventListener("click", (event) => {
		toggleZoneTypeMore(form, event.currentTarget.getAttribute("aria-expanded") !== "true");
	  });
	  // Closing the dialog resets the form, which puts Primary back without a
	  // change event.
	  form.addEventListener("reset", () => queueMicrotask(() => {
		validate(false);
		syncZoneCreateType(form);
	  }));
	  syncZoneCreateType(form);
	};

	// dhcpScopeID mirrors config.DHCPScopeID, the ID an added scope gets from
	// its name: letters and digits in lowercase, one hyphen for each run of
	// anything else, at most 32 characters.
	const dhcpScopeID = (text) => text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).join("-").slice(0, 32).replace(/-+$/, "");

	// dhcpScopeSuggestion mirrors dhcpSuggestedScope for a typed IPv4 subnet:
	// .100 to .199 on a /24 or larger, the top half of a smaller one, and the
	// first host as the router. It's null until the subnet reads as one.
	const dhcpScopeSuggestion = (subnet) => {
	  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(subnet.trim());
	  if (!match) return null;
	  const octets = match.slice(1, 5).map(Number);
	  const bits = Number(match[5]);
	  if (octets.some((octet) => octet > 255) || bits < 8 || bits > 30) return null;
	  const size = 2 ** (32 - bits);
	  const first = Math.floor(octets.reduce((sum, octet) => sum * 256 + octet, 0) / size) * size;
	  const address = (number) => [24, 16, 8, 0].map((shift) => Math.floor(number / 2 ** shift) % 256).join(".");
	  const [start, end] = size >= 256 ? [first + 100, first + 199] : [first + size / 2, first + size - 2];
	  return {range_start: address(start), range_end: address(end), router: address(first + 1)};
	};

	// setupDHCPScopeForm fills the range and router in from the subnet as it's
	// typed, without touching a value the operator typed, and shows the ID an
	// add will get from its name.
	const setupDHCPScopeForm = (form) => {
	  if (form.dataset.dhcpScopeReady === "true") return;
	  form.dataset.dhcpScopeReady = "true";
	  const name = form.querySelector("[data-dhcp-scope-name]");
	  const id = form.querySelector("[data-dhcp-scope-id]");
	  const subnet = form.querySelector("[data-dhcp-scope-subnet]");
	  const fields = [...form.querySelectorAll("[data-dhcp-scope-fill]")];
	  const filled = new WeakMap();
	  const syncID = () => { if (id) id.placeholder = dhcpScopeID(name.value) || "lan"; };
	  name.addEventListener("input", syncID);
	  subnet.addEventListener("input", () => {
		const suggestion = dhcpScopeSuggestion(subnet.value);
		for (const field of fields) {
		  if (field.value !== "" && field.value !== filled.get(field)) continue;
		  field.value = suggestion?.[field.dataset.dhcpScopeFill] ?? "";
		  filled.set(field, field.value);
		}
	  });
	  form.addEventListener("reset", () => queueMicrotask(syncID));
	};

	const setupCreateUserForm = (form) => {
	  if (!form || form.dataset.userValidationReady === "true") return;
	  form.dataset.userValidationReady = "true";
	  const dialog = form.closest("#create-user-dialog");
	  const username = form.querySelector("[data-user-username]");
	  const usernameError = form.querySelector("[data-username-error]");
	  const roles = [...form.querySelectorAll('input[name="roles"]')];
	  const groupFieldset = form.querySelector("[data-group-fieldset]");
	  const groupError = form.querySelector("[data-group-error]");
	  const groupStatus = form.querySelector("[data-group-access-status]");
	  const passwordFields = form.querySelector("[data-web-access-passwords]");
	  const password = form.querySelector("[data-user-password]");
	  const confirmation = form.querySelector("[data-user-password-confirm]");
	  const passwordError = form.querySelector("[data-password-error]");

	  const usernameMessage = () => {
		const value = username.value.trim();
		if (!value) return "Enter a username.";
		if (value.length < 3 || value.length > 64) return "Username must contain 3 to 64 characters.";
		if (!/^[a-z0-9._-]+$/.test(value)) return "Use lowercase letters, numbers, dots, underscores, or hyphens only.";
		return "";
	  };
	  const validateUsername = (show = false) => {
		const message = usernameMessage();
		username.setCustomValidity(message);
		username.toggleAttribute("aria-invalid", Boolean(message) && show);
		if (usernameError) {
		  usernameError.textContent = message;
		  usernameError.hidden = !message || !show;
		}
		return !message;
	  };
	  const updatePasswordValidation = (show = false) => {
		if (password.disabled) {
		  password.setCustomValidity("");
		  confirmation.setCustomValidity("");
		  if (passwordError) passwordError.hidden = true;
		  return true;
		}
		let message = "";
		if (password.value.length < 12) message = "Enter a password containing at least 12 characters.";
		else if (confirmation.value !== password.value) message = "Password confirmation does not match.";
		password.setCustomValidity(password.value.length < 12 ? message : "");
		confirmation.setCustomValidity(password.value.length >= 12 && confirmation.value !== password.value ? message : "");
		password.toggleAttribute("aria-invalid", Boolean(message) && show);
		confirmation.toggleAttribute("aria-invalid", Boolean(message) && show);
		if (passwordError) {
		  passwordError.textContent = message;
		  passwordError.hidden = !message || !show;
		}
		return !message;
	  };
	  const updateGroups = (showError = false) => {
		const selected = roles.filter((role) => role.checked);
		const hasWebAccess = selected.some((role) => role.dataset.roleWeb === "true");
		passwordFields.hidden = !hasWebAccess;
		passwordFields.querySelectorAll("input").forEach((input) => {
		  input.disabled = !hasWebAccess;
		  input.required = hasWebAccess;
		  if (!hasWebAccess) input.value = "";
		});
		if (groupStatus) {
		  groupStatus.classList.toggle("api-only", selected.length > 0 && !hasWebAccess);
		  groupStatus.classList.toggle("web-enabled", hasWebAccess);
		  if (selected.length === 0) groupStatus.innerHTML = "<strong>Select at least one group</strong><span>Password requirements depend on the selected group permissions.</span>";
		  else if (hasWebAccess) groupStatus.innerHTML = "<strong>Web UI access enabled</strong><span>The selected groups grant console access, so a password is required.</span>";
		  else groupStatus.innerHTML = "<strong>API-only identity</strong><span>The selected groups have no Web UI grants, so no password is required.</span>";
		}
		const missing = selected.length === 0;
		groupFieldset?.classList.toggle("invalid", missing && showError);
		if (groupError) groupError.hidden = !missing || !showError;
		if (!hasWebAccess) updatePasswordValidation(false);
		return !missing;
	  };

	  username.addEventListener("input", () => validateUsername(false));
	  username.addEventListener("blur", () => validateUsername(true));
	  username.addEventListener("invalid", () => validateUsername(true));
	  roles.forEach((role) => role.addEventListener("change", () => updateGroups(false)));
	  password.addEventListener("input", () => updatePasswordValidation(false));
	  confirmation.addEventListener("input", () => updatePasswordValidation(false));
	  password.addEventListener("blur", () => updatePasswordValidation(true));
	  confirmation.addEventListener("blur", () => updatePasswordValidation(true));
	  password.addEventListener("invalid", () => updatePasswordValidation(true));
	  confirmation.addEventListener("invalid", () => updatePasswordValidation(true));
	  form.addEventListener("submit", (event) => {
		const usernameValid = validateUsername(true);
		const groupsValid = updateGroups(true);
		const passwordValid = updatePasswordValidation(true);
		if (!groupsValid) {
		  event.preventDefault();
		  event.stopImmediatePropagation();
		  dialog?.sableSelectDialogTab?.("groups");
		  roles[0]?.focus();
		  return;
		}
		if (!usernameValid || !passwordValid || !form.checkValidity()) {
		  event.preventDefault();
		  event.stopImmediatePropagation();
		  dialog?.sableSelectDialogTab?.("info");
		  form.querySelector(":invalid")?.focus();
		  form.reportValidity();
		}
	  }, true);
	  validateUsername(false);
	  updateGroups(false);
	};

	const syncSearchClear = (input) => {
	  const clear = input?.parentElement?.querySelector("[data-search-clear]");
	  if (clear) clear.hidden = input.value === "";
	};
	document.addEventListener("input", (event) => {
	  if (event.target.matches?.("[data-search-clearable]")) syncSearchClear(event.target);
	});
	// A log search box keeps what is typed while a search runs. The box
	// itself survives the panel's swap (hx-preserve), and an answer for a term
	// the box no longer holds is dropped: the search for what it holds now is
	// still waiting out its delay, and lands instead.
	document.body.addEventListener("htmx:before:request", (event) => {
	  const ctx = event.detail?.ctx;
	  const input = ctx?.sourceElement?.closest?.("form.log-search-bar")?.querySelector("[data-search-clearable]");
	  if (!input) return;
	  ctx.sableSearchInput = input;
	  ctx.sableSearchTerm = input.value.trim();
	});
	document.body.addEventListener("htmx:before:swap", (event) => {
	  const ctx = event.detail?.ctx;
	  if (ctx?.sableSearchInput && ctx.sableSearchInput.value.trim() !== ctx.sableSearchTerm) event.preventDefault();
	});
	// The clear button comes back drawn for the term the server searched,
	// which a preserved box may have moved past.
	document.body.addEventListener("htmx:after:swap", () => {
	  document.querySelectorAll(".log-search-bar [data-search-clearable]").forEach(syncSearchClear);
	});
	document.addEventListener("click", (event) => {
	  const button = event.target.closest?.("[data-search-clear]");
	  if (!button) return;
	  const input = button.parentElement?.querySelector("[data-search-clearable]");
	  if (!input) return;
	  input.value = "";
	  button.hidden = true;
	  input.dispatchEvent(new Event("input", {bubbles: true}));
	  input.focus();
	});

	// One window scroll listener serves every live log panel. Each panel used
	// to add its own and only removed it on a later scroll, so a page that sat
	// still while refreshes replaced the panel piled up listeners for panels
	// long gone.
	const logPanelPageScrolls = new Map();
	window.addEventListener("scroll", () => {
	  for (const [panel, onScroll] of logPanelPageScrolls) {
		if (document.contains(panel)) onScroll();
		else logPanelPageScrolls.delete(panel);
	  }
	}, {passive: true});
	const forgetDetachedLogPanels = () => {
	  for (const panel of logPanelPageScrolls.keys()) {
		if (!document.contains(panel)) logPanelPageScrolls.delete(panel);
	  }
	};

	const setupLogLivePanel = (panel) => {
	  if (!panel || panel.dataset.logLiveReady === "true") return;
	  forgetDetachedLogPanels();
	  panel.dataset.logLiveReady = "true";
	  let timer = null;
	  let requestInFlight = false;
	  const button = panel.querySelector("[data-log-live-toggle]");
	  // The filters and the search box each post the live flag, so both follow it.
	  const inputs = panel.querySelectorAll("[data-log-live-input]");
	  const label = button?.querySelector("[data-log-live-label]");
	  const filtersButton = panel.querySelector("[data-query-filters-toggle]");
	  const filtersPanel = panel.querySelector("[data-query-filters]");
	  let filtersAnimation = null;
	  const animateFiltersPanel = (open) => {
		if (!filtersPanel) return;
		filtersAnimation?.cancel();
		filtersAnimation = null;
		filtersPanel.style.removeProperty("overflow");
		filtersPanel.style.removeProperty("transform-origin");
		if (open) filtersPanel.removeAttribute("hidden");
		if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
		  filtersPanel.toggleAttribute("hidden", !open);
		  return;
		}
		const fullHeight = filtersPanel.scrollHeight;
		filtersPanel.style.overflow = "hidden";
		filtersPanel.style.transformOrigin = "top right";
		const animation = filtersPanel.animate(open ? [
		  {height: "0px", opacity: 0, transform: "translateY(-0.5rem) scaleY(0.96)"},
		  {height: `${fullHeight}px`, opacity: 1, transform: "translateY(0) scaleY(1)"},
		] : [
		  {height: `${filtersPanel.offsetHeight}px`, opacity: 1, transform: "translateY(0) scaleY(1)"},
		  {height: "0px", opacity: 0, transform: "translateY(-0.4rem) scaleY(0.96)"},
		], {
		  duration: open ? 210 : 150,
		  easing: open ? "cubic-bezier(0.22, 1, 0.36, 1)" : "ease-in",
		});
		filtersAnimation = animation;
		animation.finished.then(() => {
		  if (filtersAnimation !== animation) return;
		  if (!open) filtersPanel.setAttribute("hidden", "");
		  filtersPanel.style.removeProperty("overflow");
		  filtersPanel.style.removeProperty("transform-origin");
		  filtersAnimation = null;
		}).catch(() => {});
	  };
	  const stop = () => {
		if (timer !== null) window.clearInterval(timer);
		timer = null;
	  };
	  let pollRequest = null;
	  // A refresh already on the wire still answers the filter the panel carried
	  // when it left, so it is dropped rather than allowed to land on top of the
	  // filter the operator just asked for.
	  panel.addEventListener("htmx:before:request", () => {
		if (!pollRequest) return;
		pollRequest.abort();
		pollRequest = null;
	  });
	  panel.addEventListener("htmx:before:request", (event) => {
		const ctx = event.detail?.ctx;
		if (ctx?.sourceElement === panel) {
		  pollRequest = ctx.request;
		  ctx.sableLogLiveURL = panel.dataset.liveUrl;
		}
	  });
	  // Both logs list the newest row first and a refresh replaces the whole
	  // panel, list included, so one landing while the operator reads further
	  // down would throw them back to the top. While the list is scrolled the
	  // panel keeps polling but leaves the list alone: a newer row than the one
	  // on screen shows a pill at the top instead, and the list catches up as
	  // soon as it is back at the top.
	  const list = () => panel.querySelector(".query-log-table-scroll, .runtime-log-viewer");
	  const newRows = panel.querySelector("[data-log-new-rows]");
	  const readingBelowTop = () => {
		const element = list();
		if (!element) return false;
		if (element.scrollHeight > element.clientHeight + 1) return element.scrollTop > 2;
		// On narrow screens the list grows with the page, and the page scrolls.
		return element.getBoundingClientRect().top < 0;
	  };
	  let heldForScroll = false;
	  const catchUpAtTop = () => {
		if (!heldForScroll || readingBelowTop()) return;
		heldForScroll = false;
		newRows?.setAttribute("hidden", "");
		poll();
	  };
	  newRows?.querySelector("button").addEventListener("click", () => {
		const element = list();
		const behavior = window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
		if (element.scrollHeight > element.clientHeight + 1) element.scrollTo({top: 0, behavior});
		else window.scrollBy({top: element.getBoundingClientRect().top - 96, behavior});
		// Focus left in the panel holds live refreshes, and the pill goes away
		// with the catch-up anyway.
		document.activeElement?.blur();
	  });
	  panel.addEventListener("scroll", catchUpAtTop, {capture: true, passive: true});
	  logPanelPageScrolls.set(panel, catchUpAtTop);
	  panel.addEventListener("htmx:before:swap", (event) => {
		const ctx = event.detail?.ctx;
		if (!ctx?.sableLiveRefresh) return;
		if (panel.dataset.live !== "true" || ctx.sableLogLiveURL !== panel.dataset.liveUrl) {
		  event.preventDefault();
		} else if (readingBelowTop()) {
		  heldForScroll = true;
		  event.preventDefault();
		  const fragment = (event.detail.tasks || [])[0]?.fragment;
		  const newest = fragment?.querySelector?.("[data-log-newest]")?.dataset.logNewest;
		  if (newest && newest !== panel.dataset.logNewest && newRows?.hidden) {
			const element = list();
			newRows.classList.toggle("floating", element.scrollHeight <= element.clientHeight + 1);
			newRows.removeAttribute("hidden");
			announce(newRows.textContent.trim() + " above");
		  }
		}
	  });
	  const poll = () => {
		if (!document.contains(panel)) { stop(); return; }
		if (document.hidden || requestInFlight || isLiveRegionInUse(panel) || panel.dataset.live !== "true") return;
		// Once the pill says there is something newer, there is nothing more
		// to learn until the operator goes back up for it.
		if (newRows && !newRows.hidden && readingBelowTop()) return;
		// A log in a tab that isn't showing waits; it catches up when shown.
		if (panel.closest("[data-isotope-panel][hidden]")) return;
		requestInFlight = true;
		htmx.ajax("GET", panel.dataset.liveUrl, {source: panel, target: `#${panel.id}`, swap: "outerHTML"})
		  .finally?.(() => { requestInFlight = false; pollRequest = null; });
	  };
	  const start = () => {
		stop();
		if (panel.dataset.live !== "true") return;
		timer = window.setInterval(poll, 3000);
	  };
	  // The poll URL carries the live flag itself: without it the refreshed panel
	  // comes back server-rendered as paused and the toggle looks inert.
	  const syncLiveURL = (live) => {
		const target = new URL(panel.dataset.liveUrl, window.location.origin);
		target.searchParams.set("live", live ? "1" : "0");
		panel.dataset.liveUrl = target.pathname + target.search;
	  };
	  button?.addEventListener("click", () => {
		const live = panel.dataset.live !== "true";
		panel.dataset.live = String(live);
		button.classList.toggle("active", live);
		button.setAttribute("aria-pressed", String(live));
		if (label) label.textContent = live ? "Pause" : "Live";
		inputs.forEach((input) => { input.value = live ? "1" : "0"; });
		announce(live ? "Live log updates started" : "Live log updates paused");
		syncLiveURL(live);
		if (live) { poll(); start(); } else stop();
	  });
	  filtersButton?.addEventListener("click", () => {
		const open = filtersButton.getAttribute("aria-expanded") !== "true";
		animateFiltersPanel(open);
		filtersButton.classList.toggle("active", open);
		filtersButton.setAttribute("aria-expanded", String(open));
		announce(open ? "Query log filters expanded" : "Query log filters collapsed");
		panel.querySelectorAll("[data-query-filters-input]").forEach((field) => { field.disabled = !open; });
		const liveURL = new URL(panel.dataset.liveUrl, window.location.origin);
		if (open) liveURL.searchParams.set("filters", "1");
		else liveURL.searchParams.delete("filters");
		panel.dataset.liveUrl = liveURL.pathname + liveURL.search;
	  });
	  panel.querySelector("[data-query-page-size]")?.addEventListener("change", (event) => {
		const target = new URL(panel.dataset.liveUrl, window.location.origin);
		target.searchParams.set("page", "1");
		target.searchParams.set("page_size", event.target.value);
		target.searchParams.set("live", panel.dataset.live === "true" ? "1" : "0");
		htmx.ajax("GET", target.pathname + target.search, {source: panel, target: `#${panel.id}`, swap: "outerHTML", event});
	  });
	  start();
	};

	// The fill width is server-rendered state, but a style attribute would trip
	// the console's style-src CSP. The percentage rides in on aria-valuenow and
	// is applied here instead, where CSP does not apply.
	const syncProgressFill = (track) => {
	  const fill = track?.querySelector("[data-progress-fill]");
	  if (!fill) return;
	  const percent = Number(track.getAttribute("aria-valuenow"));
	  fill.style.width = `${Number.isFinite(percent) ? Math.min(Math.max(percent, 0), 100) : 0}%`;
	};

	const updateTopStatsDialog = (dialog) => {
	  if (!dialog) return;
	  const query = dialog.querySelector("[data-top-stats-search]")?.value.trim().toLowerCase() || "";
	  const limit = Number(dialog.querySelector("[data-top-stats-limit]")?.value || 100);
	  const rows = [...dialog.querySelectorAll("[data-top-stats-row]")];
	  let visible = 0;
	  let hits = 0;
	  rows.forEach((row) => {
		const matches = Number(row.dataset.rank) <= limit && row.dataset.search.includes(query);
		row.hidden = !matches;
		if (matches) {
		  visible++;
		  hits += Number(row.dataset.hits) || 0;
		}
	  });
	  const empty = dialog.querySelector("[data-top-stats-empty]");
	  if (empty) empty.hidden = visible !== 0 || rows.length === 0;
	  const count = dialog.querySelector("[data-top-stats-count]");
	  if (count) {
		const noun = count.dataset.topStatsNoun || (dialog.id.includes("clients") ? "clients" : "domains");
		count.textContent = `${visible.toLocaleString()}${query ? ` of ${Math.min(rows.length, limit).toLocaleString()}` : ""} ${noun}`;
	  }
	  const total = dialog.querySelector("[data-top-stats-total]");
	  if (total) total.textContent = `${hits.toLocaleString()} hits`;
	  if (dialog.open && dialog.contains(document.activeElement)) announce(`${visible.toLocaleString()} results shown`);
	};

	// Insights narrows its Devices and Apps lists in place. Each list's search
	// and selects name the page URL parameter they keep, so a reload, a range
	// change, and the refresh after a rename render them back. A select matches
	// the row attribute it names, or one of the row's tags. The URL and the
	// announcement wait for a pause in typing, since Safari limits how often a
	// page may rewrite its URL.
	const listFilterTimers = new WeakMap();
	const applyListFilter = (root, changed = false) => {
	  if (!root) return;
	  const controls = [...root.querySelectorAll("[data-list-search], [data-list-select]")];
	  const search = root.querySelector("[data-list-search]")?.value.trim() || "";
	  const selects = controls.filter((control) => control.matches("[data-list-select]") && control.value);
	  const terms = search.toLowerCase().split(/\s+/).filter(Boolean);
	  let visible = 0;
	  root.querySelectorAll("[data-list-row]").forEach((row) => {
		const matches = terms.every((term) => row.dataset.listText.includes(term)) &&
		  selects.every((select) => select.dataset.listSelect === "tags"
			? row.dataset.listTags.split(" ").includes(select.value)
			: row.getAttribute(`data-list-${select.dataset.listSelect}`) === select.value);
		row.hidden = !matches;
		// The phone and desktop lists hold the same rows, so count one.
		if (matches && row.matches("tr")) visible++;
	  });
	  root.querySelectorAll("[data-list-results]").forEach((list) => { list.hidden = visible === 0; });
	  const empty = root.querySelector("[data-list-filter-empty]");
	  if (empty) empty.hidden = visible !== 0;
	  const [one, many] = (root.dataset.listNouns || "item items").split(" ");
	  const count = root.querySelector("[data-list-count]");
	  if (count) {
		const total = Number(count.dataset.listCount) || 0;
		const noun = total === 1 ? one : many;
		count.textContent = search || selects.length ? `${visible.toLocaleString()} of ${total.toLocaleString()} ${noun}` : `${total.toLocaleString()} ${noun}`;
	  }
	  if (!changed) return;
	  window.clearTimeout(listFilterTimers.get(root));
	  listFilterTimers.set(root, window.setTimeout(() => {
		const url = new URL(window.location.href);
		for (const control of controls) {
		  const value = control.value.trim();
		  if (value) url.searchParams.set(control.dataset.listParam, value);
		  else url.searchParams.delete(control.dataset.listParam);
		}
		window.history.replaceState(window.history.state, "", url);
		announce(`${visible.toLocaleString()} ${visible === 1 ? one : many} shown`);
	  }, 300));
	};
	let dialogLabelSequence = 0;
	const setupDialogAccessibility = (dialog) => {
	  if (!dialog || dialog.dataset.dialogA11yReady === "true") return;
	  dialog.dataset.dialogA11yReady = "true";
	  if (!dialog.hasAttribute("aria-label") && !dialog.hasAttribute("aria-labelledby")) {
		const heading = dialog.querySelector("h1, h2, h3");
		if (heading) {
		  if (!heading.id) heading.id = `sable-dialog-title-${++dialogLabelSequence}`;
		  dialog.setAttribute("aria-labelledby", heading.id);
		}
	  }
	  dialog.addEventListener("close", () => {
		let returnFocus = dialog.sableReturnFocus;
		dialog.sableReturnFocus = null;
		// A change made in the dialog can redraw the page behind it, invoker
		// and all. A redrawn invoker keeps its id, so focus finds it again.
		if (returnFocus && !returnFocus.isConnected && returnFocus.id) returnFocus = document.getElementById(returnFocus.id);
		if (returnFocus?.isConnected && !returnFocus.disabled) returnFocus.focus();
	  });
	};
	const setupScrollableRegion = (region) => {
	  if (!region || region.dataset.a11yScrollReady === "true") return;
	  region.dataset.a11yScrollReady = "true";
	  const sync = () => {
		const scrollable = region.scrollWidth > region.clientWidth + 1 || region.scrollHeight > region.clientHeight + 1;
		if (scrollable) {
		  region.tabIndex = 0;
		  region.setAttribute("role", "region");
		  if (!region.hasAttribute("aria-label") && !region.hasAttribute("aria-labelledby")) {
			region.setAttribute("aria-label", region.querySelector("caption")?.textContent?.trim() || "Scrollable content");
		  }
		} else if (region.dataset.a11yScrollManaged === "true") {
		  region.removeAttribute("tabindex");
		  region.removeAttribute("role");
		  region.removeAttribute("aria-label");
		}
		region.dataset.a11yScrollManaged = String(scrollable);
	  };
	  window.requestAnimationFrame(sync);
	  if (window.ResizeObserver) new ResizeObserver(sync).observe(region);
	};

	const interactiveComponentSelector = ".styled-select, .styled-time, [data-resolver-combobox], [data-device-picker]";
	const disposeInteractiveComponent = (component) => {
	  component?.sableDispose?.();
	};
	const interactiveRemovalObserver = new MutationObserver((records) => {
	  const removedComponents = new Set();
	  records.forEach(({removedNodes}) => removedNodes.forEach((node) => {
		if (!(node instanceof Element)) return;
		if (node.matches(interactiveComponentSelector)) removedComponents.add(node);
		node.querySelectorAll(interactiveComponentSelector).forEach((component) => removedComponents.add(component));
	  }));
	  queueMicrotask(() => removedComponents.forEach((component) => {
		if (!component.isConnected) disposeInteractiveComponent(component);
	  }));
	});
	interactiveRemovalObserver.observe(document, {childList: true, subtree: true});

	// A rolling update restarts the server this page talks to, yet the page
	// keeps running the console it loaded. Once a rollout the page watched is
	// over, and the server restarted since the page loaded, the page reloads to
	// run the new console, announcing the update when the rollout completed.
	let rolloutWatch = null;
	const followRollout = (panel) => {
	  const {rolloutId, rolloutActive, rolloutPhase, rolloutVersion, instanceId} = panel.dataset;
	  if (!instanceId) return;
	  rolloutWatch ??= {instance: instanceId, watched: ""};
	  if (!rolloutId) return;
	  if (rolloutActive === "true") {
		rolloutWatch.watched = rolloutId;
		return;
	  }
	  if (rolloutWatch.watched !== rolloutId || instanceId === rolloutWatch.instance) return;
	  rolloutWatch.watched = "";
	  if (rolloutPhase === "complete" && rolloutVersion) {
		try {
		  sessionStorage.setItem(UPDATE_COMPLETED_KEY, rolloutVersion);
		} catch {
		  // The confirmation is a courtesy; the reload matters more.
		}
	  }
	  window.location.reload();
	};

	// Each entry sets up one behaviour on every element its selector matches,
	// whether that is the swapped root itself or something inside it. Order
	// matters where one setup reads what another leaves behind.
	// The forwarder editor keeps resolver.forwarders as rows, each carrying a
	// hidden "forwarders" field, so the settings form saves them in the order
	// shown. Edit as Text swaps the rows for one textarea under the same name;
	// only one of the two is enabled at a time. Test Forwarders redraws the
	// rows from the saved list, so it waits until changes are saved.
	const consoleHeaders = () => {
	  try { return JSON.parse(document.body.getAttribute("hx-headers:inherited") || document.body.getAttribute("hx-headers") || "{}"); } catch (_) { return {}; }
	};
	const checkForwarders = async (lines) => {
	  const response = await fetch("/ui/settings/forwarders/check", {
		method: "POST",
		headers: {...consoleHeaders(), "HX-Request": "true", "Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
		body: new URLSearchParams({forwarders: lines.join("\n")}),
	  });
	  if (!response.ok) throw new Error(response.status === 403 ? "You don't have permission to change forwarders." : `Sable couldn't check the forwarders (HTTP ${response.status}).`);
	  return response.json();
	};
	const setupForwarderEditor = (root) => {
	  if (!root || root.dataset.forwarderEditorReady === "true") return;
	  root.dataset.forwarderEditorReady = "true";
	  const template = root.querySelector("[data-forwarder-row-template]");
	  const textPanel = root.querySelector("[data-forwarder-text-panel]");
	  const textarea = root.querySelector("[data-forwarder-text]");
	  const textError = root.querySelector("[data-forwarder-text-error]");
	  const textToggle = root.querySelector("[data-forwarder-text-toggle]");
	  const testButton = root.querySelector("[data-forwarder-test]");
	  const addButton = root.querySelector("[data-forwarder-add]");
	  const body = () => root.querySelector("[data-forwarder-body]");
	  const rowsBody = () => root.querySelector("[data-forwarder-rows]");
	  const rows = () => [...(rowsBody()?.querySelectorAll(":scope > [data-forwarder-row]") || [])];
	  const values = () => rows().map((row) => row.querySelector("[data-forwarder-value]").value);
	  let dirty = false;
	  const sync = () => {
		const list = rows();
		// A replica can't change forwarders; its buttons stay as the
		// read-only pass left them.
		const settable = (button) => button && button.dataset.replicaPrimaryOnly !== "true";
		list.forEach((row, index) => {
		  const up = row.querySelector('[data-forwarder-move="-1"]');
		  const down = row.querySelector('[data-forwarder-move="1"]');
		  if (settable(up)) up.disabled = index === 0;
		  if (settable(down)) down.disabled = index === list.length - 1;
		});
		const empty = rowsBody()?.querySelector("[data-forwarder-empty]");
		if (empty) empty.hidden = list.length > 0;
		if (testButton) {
		  testButton.disabled = dirty || textareaActive();
		  testButton.title = dirty || textareaActive() ? "Save your changes to test them." : "Ask each saved forwarder example.com and dnssec-failed.org from this node";
		}
	  };
	  const changed = () => {
		dirty = true;
		// Hidden fields don't fire input, so tell the form it has been edited.
		root.closest("form")?.dispatchEvent(new Event("change", {bubbles: true}));
		sync();
	  };
	  const textareaActive = () => textPanel && !textPanel.hidden;
	  const label = (row, forwarder) => {
		row.querySelector("[data-forwarder-value]").value = forwarder;
		row.querySelector("[data-forwarder-label]").textContent = forwarder;
		const kind = row.querySelector("[data-forwarder-kind]");
		if (kind) {
		  const lower = forwarder.toLowerCase();
		  kind.textContent = lower.startsWith("https://") ? "DNS over HTTPS" : lower.startsWith("tls://") ? "DNS over TLS" :
			lower.startsWith("quic://") ? "DNS over QUIC" : lower.startsWith("tcp://") ? "Plain DNS over TCP" : "Plain DNS";
		}
		row.querySelector('[data-forwarder-move="-1"]').setAttribute("aria-label", `Move ${forwarder} up`);
		row.querySelector('[data-forwarder-move="1"]').setAttribute("aria-label", `Move ${forwarder} down`);
		row.querySelector("[data-forwarder-remove]").setAttribute("aria-label", `Remove ${forwarder}`);
		row.querySelector("[data-forwarder-edit]")?.setAttribute("aria-label", `Edit ${forwarder}`);
	  };
	  const newRow = (forwarder) => {
		const row = template.content.firstElementChild.cloneNode(true);
		label(row, forwarder);
		return row;
	  };
	  // Puts the rows in the given order, keeping each saved row (and its
	  // numbers) and adding rows for the rest.
	  const setRows = (forwarders) => {
		const existing = new Map(rows().map((row) => [row.querySelector("[data-forwarder-value]").value, row]));
		const tbody = rowsBody();
		const empty = tbody.querySelector("[data-forwarder-empty]");
		rows().forEach((row) => row.remove());
		forwarders.forEach((forwarder) => tbody.insertBefore(existing.get(forwarder) || newRow(forwarder), empty));
	  };
	  // flash marks a row that just moved or changed, so the eye can follow it.
	  const flash = (row) => {
		row.classList.remove("just-moved");
		void row.offsetWidth;
		row.classList.add("just-moved");
		window.setTimeout(() => row.classList.remove("just-moved"), 1200);
	  };
	  const announceMove = (row) => {
		const list = rows();
		announce(`Moved ${row.querySelector("[data-forwarder-value]").value} to position ${list.indexOf(row) + 1} of ${list.length}`);
	  };
	  // Replaces a row's forwarder where it stands. Its numbers were for the
	  // old forwarder, so it becomes a new, unsaved row.
	  root.sableReplaceForwarder = (row, forwarder) => {
		const current = row.querySelector("[data-forwarder-value]").value;
		if (forwarder === current) return row;
		if (values().includes(forwarder)) return null;
		const replacement = newRow(forwarder);
		row.replaceWith(replacement);
		changed();
		flash(replacement);
		announce(`Changed ${current} to ${forwarder}`);
		return replacement;
	  };
	  root.sableAddForwarder = (forwarder) => {
		if (values().includes(forwarder)) return false;
		if (textareaActive()) {
		  textarea.value = `${textarea.value.trim()}\n${forwarder}`.trim();
		} else {
		  const row = newRow(forwarder);
		  rowsBody().insertBefore(row, rowsBody().querySelector("[data-forwarder-empty]"));
		  flash(row);
		}
		changed();
		return true;
	  };
	  const setTextMode = (on) => {
		textPanel.hidden = !on;
		textarea.disabled = !on;
		body().hidden = on;
		rows().forEach((row) => { row.querySelector("[data-forwarder-value]").disabled = on; });
		textToggle.setAttribute("aria-pressed", String(on));
		const toggleLabel = textToggle.querySelector("span:last-child") || textToggle;
		toggleLabel.textContent = on ? "Done" : "Edit as Text";
		addButton.hidden = false;
		if (textError) textError.hidden = true;
		sync();
	  };
	  textToggle?.addEventListener("click", async () => {
		if (!textareaActive()) {
		  textarea.value = values().join("\n");
		  setTextMode(true);
		  textarea.focus();
		  return;
		}
		const lines = textarea.value.split(/[\n\r,]+/).map((line) => line.trim()).filter(Boolean);
		textToggle.disabled = true;
		try {
		  const result = await checkForwarders(lines);
		  if (result.error) {
			textError.textContent = result.error;
			textError.hidden = false;
			textarea.focus();
			return;
		  }
		  const before = values().join("\n");
		  setRows(result.forwarders);
		  if (values().join("\n") !== before) changed();
		  setTextMode(false);
		  textToggle.focus();
		} catch (error) {
		  textError.textContent = error.message;
		  textError.hidden = false;
		} finally {
		  textToggle.disabled = false;
		}
	  });
	  textarea?.addEventListener("input", () => { dirty = true; sync(); });
	  root.addEventListener("click", (event) => {
		const move = event.target.closest("[data-forwarder-move]");
		const remove = event.target.closest("[data-forwarder-remove]");
		const edit = event.target.closest("[data-forwarder-edit]");
		const row = (move || remove || edit)?.closest("[data-forwarder-row]");
		if (!row) return;
		if (edit) {
		  document.querySelector("[data-add-forwarder-form]")?.sableEdit?.(row, row.querySelector("[data-forwarder-value]").value, edit);
		  return;
		}
		if (remove) {
		  const next = row.nextElementSibling?.matches("[data-forwarder-row]") ? row.nextElementSibling : row.previousElementSibling;
		  row.remove();
		  changed();
		  (next?.querySelector("[data-forwarder-remove]") || addButton)?.focus();
		  return;
		}
		const sibling = move.dataset.forwarderMove === "-1" ? row.previousElementSibling : row.nextElementSibling;
		if (!sibling?.matches("[data-forwarder-row]")) return;
		if (move.dataset.forwarderMove === "-1") sibling.before(row); else sibling.after(row);
		changed();
		flash(row);
		announceMove(row);
		(move.disabled ? row.querySelector(`[data-forwarder-move="${-Number(move.dataset.forwarderMove)}"]`) : move)?.focus();
	  });
	  // Dragging a row is a shortcut for the move buttons, which stay the way
	  // to reorder from a keyboard or a phone.
	  // The dragged row stays where it is, outlined, while a line shows where
	  // it will land; it moves only on drop.
	  let dragged = null;
	  let dropTarget = null;
	  let dropAfter = false;
	  // The marker is its own element over the table, not part of a row, so
	  // its dot can sit outside the table's left border without being
	  // clipped by the table's scroller.
	  const dropMarker = () => {
		const container = body();
		let marker = container?.querySelector(":scope > .forwarder-drop-marker");
		if (container && !marker) {
		  marker = document.createElement("div");
		  marker.className = "forwarder-drop-marker";
		  marker.setAttribute("aria-hidden", "true");
		  marker.hidden = true;
		  container.append(marker);
		}
		return marker;
	  };
	  const showDropMarker = (row, after) => {
		const marker = dropMarker();
		const table = row.closest(".forwarder-table");
		if (!marker || !table) return;
		const origin = body().getBoundingClientRect();
		const box = row.getBoundingClientRect();
		const frame = table.getBoundingClientRect();
		marker.style.top = `${(after ? box.bottom : box.top) - origin.top}px`;
		marker.style.left = `${frame.left - origin.left}px`;
		marker.style.width = `${frame.width}px`;
		marker.hidden = false;
	  };
	  const clearDropMarker = () => {
		const marker = body()?.querySelector(":scope > .forwarder-drop-marker");
		if (marker) marker.hidden = true;
		dropTarget = null;
	  };
	  root.addEventListener("dragstart", (event) => {
		dragged = event.target.closest?.("[data-forwarder-row]");
		if (!dragged) return;
		event.dataTransfer.effectAllowed = "move";
		event.dataTransfer.setData("text/plain", dragged.querySelector("[data-forwarder-value]").value);
		// Mark it after the browser has taken its picture, so the picture
		// shows the row as it was.
		window.requestAnimationFrame(() => dragged?.classList.add("dragging"));
		rowsBody()?.classList.add("reordering");
	  });
	  root.addEventListener("dragover", (event) => {
		if (!dragged) return;
		const over = event.target.closest?.("[data-forwarder-row]");
		if (!over) return;
		event.preventDefault();
		event.dataTransfer.dropEffect = "move";
		const box = over.getBoundingClientRect();
		let after = event.clientY >= box.top + box.height / 2;
		let target = over;
		// Normalize to "before the next row" so a gap has one marker.
		if (after && over.nextElementSibling?.matches("[data-forwarder-row]")) { target = over.nextElementSibling; after = false; }
		// Dropping right next to itself changes nothing, so show nothing.
		const noop = target === dragged || (!after && target.previousElementSibling === dragged) || (after && target === dragged);
		if (target === dropTarget && after === dropAfter) return;
		clearDropMarker();
		if (noop) return;
		dropTarget = target;
		dropAfter = after;
		showDropMarker(target, after);
	  });
	  root.addEventListener("drop", (event) => {
		if (!dragged) return;
		event.preventDefault();
		if (dropTarget) {
		  if (dropAfter) dropTarget.after(dragged); else dropTarget.before(dragged);
		  changed();
		  flash(dragged);
		  announceMove(dragged);
		}
		clearDropMarker();
	  });
	  root.addEventListener("dragleave", (event) => {
		if (dragged && !rowsBody()?.contains(event.relatedTarget)) clearDropMarker();
	  });
	  root.addEventListener("dragend", () => {
		if (!dragged) return;
		dragged.classList.remove("dragging");
		rowsBody()?.classList.remove("reordering");
		clearDropMarker();
		dragged = null;
	  });
	  // A test or save redraws the rows from the saved list.
	  root.addEventListener("htmx:after:swap", () => { dirty = false; sync(); });
	  root.closest("form")?.addEventListener("reset", () => { dirty = false; sync(); });
	  sync();
	};

	const forwarderPresets = {
	  cloudflare: {https: ["https://cloudflare-dns.com/dns-query", "1.1.1.1"], tls: ["cloudflare-dns.com", "1.1.1.1"], udp: ["1.1.1.1", ""], tcp: ["1.1.1.1", ""]},
	  quad9: {https: ["https://dns.quad9.net/dns-query", "9.9.9.9"], tls: ["dns.quad9.net", "9.9.9.9"], udp: ["9.9.9.9", ""], tcp: ["9.9.9.9", ""]},
	  google: {https: ["https://dns.google/dns-query", "8.8.8.8"], tls: ["dns.google", "8.8.8.8"], udp: ["8.8.8.8", ""], tcp: ["8.8.8.8", ""]},
	  adguard: {https: ["https://dns.adguard-dns.com/dns-query", "94.140.14.14"], tls: ["dns.adguard-dns.com", "94.140.14.14"], quic: ["dns.adguard-dns.com", "94.140.14.14"], udp: ["94.140.14.14", ""], tcp: ["94.140.14.14", ""]},
	};
	// forwarderHost is the host part of what the Server field holds, without
	// a scheme, path, or port, so the dialog knows whether it is an address.
	const forwarderHost = (server) => {
	  let rest = server.trim().replace(/^[a-z]+:\/\//i, "").split("/")[0];
	  if (rest.startsWith("[")) return rest.slice(1, rest.indexOf("]") > 0 ? rest.indexOf("]") : undefined);
	  if ((rest.match(/:/g) || []).length === 1) rest = rest.split(":")[0];
	  return rest;
	};
	const isAddressLiteral = (host) => /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || (host.includes(":") && /^[0-9a-f:.]+$/i.test(host));
	const composeForwarder = (transport, server, bootstrap) => {
	  let value = server.trim().replace(/^[a-z]+:\/\//i, "");
	  if (!value) return "";
	  const needsBootstrap = transport !== "udp" && transport !== "tcp" && !isAddressLiteral(forwarderHost(value));
	  const suffix = needsBootstrap && bootstrap.trim() ? ` (${bootstrap.trim()})` : "";
	  if (transport === "https") {
		if (!value.includes("/")) value += "/dns-query";
		return `https://${value}${suffix}`;
	  }
	  if (transport === "udp") return value;
	  return `${transport}://${value}${suffix}`;
	};
	const setupAddForwarderDialog = (form) => {
	  if (!form || form.dataset.addForwarderReady === "true") return;
	  form.dataset.addForwarderReady = "true";
	  const provider = form.querySelector("[data-forwarder-provider]");
	  const transport = form.querySelector("[data-forwarder-transport]");
	  const server = form.querySelector("[data-forwarder-server]");
	  const bootstrap = form.querySelector("[data-forwarder-bootstrap]");
	  const bootstrapField = form.querySelector("[data-forwarder-bootstrap-field]");
	  const serverHelp = form.querySelector("[data-forwarder-server-help]");
	  const preview = form.querySelector("[data-forwarder-preview]");
	  const error = form.querySelector("[data-forwarder-add-error]");
	  const dialog = form.closest("dialog");
	  const title = dialog?.querySelector("h2");
	  const description = dialog?.querySelector(".dialog-header p");
	  const submitButton = form.querySelector('button[type="submit"]');
	  const addText = {title: title?.textContent, description: description?.textContent, submit: submitButton?.textContent};
	  let editing = null;
	  const update = () => {
		const encrypted = transport.value !== "udp" && transport.value !== "tcp";
		bootstrapField.hidden = !encrypted || !server.value.trim() || isAddressLiteral(forwarderHost(server.value));
		server.placeholder = transport.value === "https" ? "https://dns.example.com/dns-query" : encrypted ? "dns.example.com" : "192.0.2.53";
		serverHelp.textContent = transport.value === "https" ? "The server's DNS over HTTPS URL. Without a path, Sable uses /dns-query." : "A host name or IP address, with :port if it isn't the default.";
		preview.textContent = composeForwarder(transport.value, server.value, bootstrap.value) || "—";
		error.hidden = true;
	  };
	  const applyPreset = () => {
		const presets = forwarderPresets[provider.value];
		[...transport.options].forEach((option) => { option.disabled = Boolean(presets) && !presets[option.value]; });
		if (presets) {
		  if (!presets[transport.value]) transport.value = "https";
		  [server.value, bootstrap.value] = presets[transport.value];
		}
		transport.sableSyncStyledSelect?.();
		update();
	  };
	  provider.addEventListener("change", applyPreset);
	  transport.addEventListener("change", () => {
		if (forwarderPresets[provider.value]) applyPreset(); else update();
	  });
	  server.addEventListener("input", () => {
		// Typing over a preset makes it a custom forwarder.
		if (forwarderPresets[provider.value]) { provider.value = "custom"; [...transport.options].forEach((option) => { option.disabled = false; }); provider.sableSyncStyledSelect?.(); transport.sableSyncStyledSelect?.(); }
		update();
	  });
	  bootstrap.addEventListener("input", update);
	  // sableEdit opens the dialog on a row's forwarder: it finds the
	  // transport, server, and IP address in the line, and the provider when
	  // the line is one of the presets.
	  form.sableEdit = (row, value, opener) => {
		editing = {row, opener};
		const bootstrapMatch = value.match(/^(.*?)\s*\(([^)]*)\)\s*$/);
		const address = (bootstrapMatch ? bootstrapMatch[1] : value).trim();
		const scheme = address.match(/^([a-z]+):\/\//i)?.[1].toLowerCase() || "udp";
		transport.value = ["https", "tls", "quic", "udp", "tcp"].includes(scheme) ? scheme : "udp";
		server.value = scheme === "https" ? address : address.replace(/^[a-z]+:\/\//i, "");
		bootstrap.value = bootstrapMatch ? bootstrapMatch[2].trim() : "";
		const match = Object.entries(forwarderPresets).find(([, presets]) => {
		  const preset = presets[transport.value];
		  return preset && composeForwarder(transport.value, preset[0], preset[1]) === value;
		});
		provider.value = match ? match[0] : "custom";
		[...transport.options].forEach((option) => { option.disabled = Boolean(match) && !forwarderPresets[match[0]][option.value]; });
		provider.sableSyncStyledSelect?.();
		transport.sableSyncStyledSelect?.();
		if (title) title.textContent = "Edit Forwarder";
		if (description) description.textContent = "Change this forwarder where it stands in the list; save the settings to use it.";
		if (submitButton) submitButton.textContent = "Save Forwarder";
		form.querySelector("[data-forwarder-preview-label]").textContent = "Saves as";
		update();
		dialog?.showModal();
		server.focus();
	  };
	  dialog?.addEventListener("close", () => {
		const returnFocus = editing?.opener;
		editing = null;
		if (title) title.textContent = addText.title;
		if (description) description.textContent = addText.description;
		if (submitButton) submitButton.textContent = addText.submit;
		form.querySelector("[data-forwarder-preview-label]").textContent = "Adds";
		if (returnFocus?.isConnected) returnFocus.focus();
		form.reset();
		[...transport.options].forEach((option) => { option.disabled = false; });
		provider.sableSyncStyledSelect?.();
		transport.sableSyncStyledSelect?.();
		update();
	  });
	  form.addEventListener("submit", async (event) => {
		event.preventDefault();
		const editor = document.querySelector("[data-forwarder-editor]");
		const forwarder = composeForwarder(transport.value, server.value, bootstrap.value);
		const fail = (message, field) => { error.textContent = message; error.hidden = false; (field || server).focus(); };
		if (!forwarder) return fail("Enter the server's address.");
		if (!bootstrapField.hidden && !bootstrap.value.trim()) return fail("Enter the server's IP address, so Sable can reach it without looking its name up through itself.", bootstrap);
		const submit = form.querySelector('button[type="submit"]');
		submit.disabled = true;
		try {
		  const result = await checkForwarders([forwarder]);
		  if (result.error) return fail(result.error);
		  const checked = result.forwarders[0] || forwarder;
		  if (editing) {
			const replaced = editor?.sableReplaceForwarder(editing.row, checked);
			if (!replaced) return fail("That forwarder is already in the list.");
			// Focus returns to the row's edit button once the dialog closes.
			editing.opener = replaced.querySelector("[data-forwarder-edit]");
		  } else if (!editor?.sableAddForwarder(checked)) {
			return fail("That forwarder is already in the list.");
		  }
		  dialog?.close();
		} catch (failure) {
		  fail(failure.message);
		} finally {
		  submit.disabled = false;
		}
	  });
	  update();
	};

	const swappedContentSetups = [
	  ["#cluster-updates", followRollout],
	  ["[data-resolver-combobox]", setupResolverCombobox],
	  // Range pickers populate their year choices before their native selects are
	  // promoted into styled comboboxes.
	  ["[data-range-popover]", setupRangePicker],
	  ["select[data-styled-select]", setupStyledSelect],
	  ["dialog", setupDialogAccessibility],
	  [".table-scroll, .admin-desktop-table", setupScrollableRegion],
	  ["[data-top-stats-dialog]", updateTopStatsDialog],
	  ["[data-list-filter-root]", applyListFilter],
	  ['input[type="time"][data-styled-time]', setupStyledTime],
	  ["[data-device-picker]", setupDevicePicker],
	  ["[data-chart-plot]", setupQueryChartHover],
	  ["[data-donut]", setupDonutChart],
	  ["[data-insight-chart]", setupInsightChart],
	  ["[data-toast]", setupToast],
	  ["[data-split-button]", setupSplitButton],
	  ["[data-dnssec-denial]", syncDNSSECDenial],
	  ["[data-isotope-tabs]", setupIsotopeTabs],
	  ["[data-blocking-root]", setupBlockingTabs],
	  ["[data-catalog-tabs]", setupCatalogTabs],
	  ["[data-certificate-settings]", setupCertificateSettings],
	  ["[data-acme-provider-root]", setupDNSProviderFields],
	  ["[data-dynamic-dns-editor]", setupDynamicDNSPublishers],
	  ["[data-forwarder-editor]", setupForwarderEditor],
	  ["[data-add-forwarder-form]", setupAddForwarderDialog],
	  ["[data-cluster-onboarding]", setupClusterOnboarding],
	  ["[data-sable-restart]", setupManagedRestart],
	  ["[data-dialog-tabs]", setupDialogTabs],
	  ["[data-cluster-tls-accordion]", setupClusterTLSAccordion],
	  ["[data-create-user-form]", setupCreateUserForm],
	  ["[data-zone-create-form]", setupCreateZoneForm],
	  ["[data-dhcp-scope-form]", setupDHCPScopeForm],
	  ["[data-unifi-auth-root]", setupUniFiAuthModes],
	  ["[data-unifi-zone-rows]", setupUniFiZoneRows],
	  ["[data-log-live-panel]", setupLogLivePanel],
	  ['[role="progressbar"]', syncProgressFill],
	];
	const initializeSwappedContent = (root) => {
	  if (!root) return;
	  setupReplicaReadOnly(root);
	  for (const [selector, setup] of swappedContentSetups) {
	    if (root.matches?.(selector)) setup(root);
	    // Pass only the element: forEach's index and array would land in a
	    // setup's optional second argument, such as applyListFilter's changed.
	    root.querySelectorAll?.(selector).forEach((element) => setup(element));
	  }
	};
	const CONTROL_HOLD_MS = 10000;
	const INTERACTIVE_CONTENT = 'a[href], button, input, select, textarea, summary, [tabindex], [contenteditable="true"], dialog[open]';
	const editedForms = new WeakSet();
	let pointerControl = null;
	let pointerHoldUntil = 0;

	// A stable control id lets htmx restore focus. Other controls, open widgets,
	// and drafts must keep their existing DOM until the operator is finished.
	function isLiveRegionInUse(root, fragment) {
	  if (!root) return false;
	  // Initial skeleton loads can finish behind a dialog; they have no controls
	  // or dialog return target to remove, and a load event will not retry.
	  if (document.querySelector("dialog[open]") && (root.matches(INTERACTIVE_CONTENT) || root.querySelector(INTERACTIVE_CONTENT))) return true;
	  if (root.querySelector('details[open], [data-open="true"], [data-range-popover]:not([hidden])')) return true;
	  if (root.contains(pointerControl) && performance.now() < pointerHoldUntil) return true;
	  const forms = root.matches?.("form") ? [root] : root.querySelectorAll("form");
	  if ([...forms].some(form => editedForms.has(form))) return true;

	  const active = document.activeElement;
	  if (!active || active === document.body || !root.contains(active)) return false;
	  const replacement = active.id && fragment?.querySelector(`#${CSS.escape(active.id)}`);
	  return !replacement || replacement.tagName !== active.tagName || !replacement.matches(INTERACTIVE_CONTENT) ||
	    replacement.disabled || replacement.closest("[hidden], [inert]");
	}

	function installLiveRefresh() {
	  const markEdited = event => {
	    const form = event.target.closest?.("form");
	    if (form) editedForms.add(form);
	  };
	  document.body.addEventListener("input", markEdited);
	  document.body.addEventListener("change", event => {
	    markEdited(event);
	    pointerControl = null;
	  });
	  document.body.addEventListener("reset", event => {
	    queueMicrotask(() => {
	      if (!event.defaultPrevented) editedForms.delete(event.target);
	    });
	  });
	  document.body.addEventListener("pointerdown", event => {
	    // Safari can open a native control without moving keyboard focus to it.
	    pointerControl = event.target.closest?.("input, select, textarea, label") || null;
	    pointerHoldUntil = performance.now() + CONTROL_HOLD_MS;
	  });
	  document.body.addEventListener("htmx:before:request", event => {
	    const ctx = event.detail?.ctx;
	    if (!ctx?.sourceElement?.matches("[data-live-refresh]")) return;
	    // A panel left in the page after it closes stops polling until it
	    // opens again.
	    if (ctx.sourceElement.closest("dialog:not([open])")) {
	      event.preventDefault();
	      return;
	    }
	    const type = ctx.sourceEvent?.type;
	    ctx.sableLiveRefresh = !type || type === "every" || type === "load";
	  });
	  document.body.addEventListener("htmx:before:swap", event => {
	    const {ctx, tasks = []} = event.detail || {};
	    if (!ctx?.sableLiveRefresh) return;
	    // Check when the response lands: focus or edits may have changed while
	    // the request was in flight. Discard it and let the next poll catch up.
	    if (!ctx.sourceElement.isConnected || tasks.some(task => isLiveRegionInUse(task.target, task.fragment))) {
	      event.preventDefault();
	    }
	  });
	}

	const blockListRequest = "[data-block-list-add], [data-blocking-update]";

	function installBlockListFeedback() {
	  document.body.addEventListener("htmx:before:request", (event) => {
	    const source = event.detail?.ctx?.sourceElement;
	    if (event.defaultPrevented || !source?.matches?.(blockListRequest)) return;
	    source.setAttribute("aria-busy", "true");
	    source.closest("[data-blocking-root]")?.querySelector("[data-block-list-error]")?.remove();
	  });

	  document.body.addEventListener("htmx:finally:request", (event) => {
	    const ctx = event.detail?.ctx;
	    const source = ctx?.sourceElement;
	    if (!source?.matches?.(blockListRequest)) return;
	    source.removeAttribute("aria-busy");
	    // Rendered responses replace the source and already include their own toast.
	    if (!source.isConnected) return;
	    if (ctx.response && ctx.response.status < 400 && !ctx.status?.startsWith("error:")) return;

	    const root = source.closest("[data-blocking-root]");
	    const template = root?.querySelector("[data-block-list-error-toast]");
	    const region = template?.content.firstElementChild?.cloneNode(true);
	    if (!region) return;
	    root.querySelector("[data-block-list-error]")?.remove();
	    region.setAttribute("data-block-list-error", "");
	    region.setAttribute("data-notification-local", "");
	    // Keep the toast above an open modal without moving the form or its fields.
	    (root.querySelector("dialog[open]") || root).append(region);
	    setupToast(region.querySelector("[data-toast]"));
	  });
	}

	installLiveRefresh();
	installBlockListFeedback();

	const describeFocus = (element) => element && element !== document.body ? {
	  id: element.id,
	  tag: element.tagName,
	  name: element.getAttribute("name"),
	  label: element.getAttribute("aria-label"),
	  type: element.getAttribute("type"),
	  text: element.textContent?.trim(),
	} : null;
	const restoreFocus = (root, descriptor) => {
	  if (!root || !descriptor) return false;
	  let match = descriptor.id ? document.getElementById(descriptor.id) : null;
	  if (!match) {
		const candidates = [root, ...(root.querySelectorAll?.(descriptor.tag.toLowerCase()) || [])]
		  .filter((candidate) => candidate.tagName === descriptor.tag);
		match = candidates.find((candidate) => descriptor.label && candidate.getAttribute("aria-label") === descriptor.label) ||
		  candidates.find((candidate) => descriptor.name && candidate.getAttribute("name") === descriptor.name && candidate.getAttribute("type") === descriptor.type) ||
		  candidates.find((candidate) => descriptor.text && candidate.textContent?.trim() === descriptor.text);
	  }
	  if (!match || match.disabled || match.hidden) return false;
	  match.focus({preventScroll: true});
	  return document.activeElement === match;
	};
	document.body.addEventListener("htmx:before:request", (event) => {
	  const ctx = event.detail?.ctx;
	  if (!ctx || ctx.sourceEvent?.isTrusted !== true) return;
	  ctx.sableA11yUserRequest = true;
	  if (ctx.target?.contains(document.activeElement)) ctx.sableA11yFocus = describeFocus(document.activeElement);
	});

	// htmx 4 swaps error responses by default. Keep bare server errors out of UI
	// targets while allowing handlers that rendered a complete console fragment,
	// error banner included, to replace their panel.
	document.body.addEventListener("htmx:after:request", (event) => {
	  const ctx = event.detail?.ctx;
	  if (!ctx?.response || ctx.response.status < 400) return;
	  if (ctx.response.headers.get("X-Sable-Console-Fragment") !== "true") ctx.swap = "none";
	});
	document.body.addEventListener("htmx:before:swap", (event) => {
	  if (event.defaultPrevented) return;
	  for (const task of event.detail?.tasks || []) {
		if (["runtime-stats", "cluster-content", "cluster-live-status"].includes(task.target?.id)) {
		  liveStatSnapshots.set(task.target.id, captureLiveStats(task.target));
		}
	  }
	});
	document.body.addEventListener("htmx:after:swap", (event) => {
	  const ctx = event.detail?.ctx;
	  if (ctx?.sableA11yUserRequest) {
		const target = ctx.target;
		const activeWasReplaced = !document.activeElement || document.activeElement === document.body;
		if (activeWasReplaced && !restoreFocus(target, ctx.sableA11yFocus) && target?.focus) target.focus({preventScroll: true});
		const heading = target?.querySelector?.("h1, h2, h3")?.textContent?.trim();
		announce(`${heading || "Content"} updated`);
	  }
	  for (const [id, snapshot] of liveStatSnapshots) {
		const current = document.getElementById(id);
		if (current) window.requestAnimationFrame(() => animateLiveStats(current, snapshot));
	  }
	  liveStatSnapshots.clear();
	});

	initializeSwappedContent(document);
	document.body.addEventListener("htmx:after:process", (event) => {
	  const root = event.target;
	  initializeSwappedContent(root);
	  if (root?.id === "api-token-result" && root.querySelector(".token-created")) {
		const dialog = root.closest("#create-token-dialog");
		dialog?.querySelector("[data-token-fields]")?.setAttribute("hidden", "");
		dialog?.querySelector("[data-token-submit]")?.setAttribute("hidden", "");
		const close = dialog?.querySelector("[data-token-close]");
		if (close) (close.querySelector("span") ?? close).textContent = "Close";
		dialog?.setAttribute("data-token-created", "true");
	  }
	});

	document.addEventListener("click", (event) => {
	  if (event.target.closest?.("[data-reload-page]")) window.location.reload();
	});

	document.addEventListener("click", (event) => {
	  const button = event.target.closest?.("[data-permission-select]");
	  if (!button) return;
	  const surface = button.closest(".permission-surface");
	  if (!surface) return;
	  // "read" keeps only the choices marked as changing nothing.
	  const choice = button.dataset.permissionSelect;
	  surface.querySelectorAll('.permission-checks input[type="checkbox"]:not(:disabled)').forEach((input) => {
		input.checked = choice === "all" || (choice === "read" && input.dataset.readOnly === "true");
	  });
	  // Let anything summarizing these choices, such as the MCP wizard's
	  // grant list, catch up.
	  surface.querySelector('.permission-checks input[type="checkbox"]')?.dispatchEvent(new Event("change", {bubbles: true}));
	});

	// With tokens already made, the MCP wizard folds the token form behind
	// New Token.
	document.addEventListener("click", (event) => {
	  const reveal = event.target.closest?.("[data-mcp-new-token] button");
	  if (!reveal) return;
	  const section = reveal.closest("#mcp-access-token");
	  const form = section?.querySelector("[data-mcp-token-form]");
	  if (!form) return;
	  reveal.closest("[data-mcp-new-token]").hidden = true;
	  form.hidden = false;
	  form.querySelector("input")?.focus();
	});

	// mcpGrantGaps compares the MCP setup wizard's checked tools with the
	// group it made: the grants the tools need, the ones the group lacks or
	// adds, and the checked tools that lack their grant.
	const mcpGrantGaps = (form) => {
	  const checked = [...(form?.querySelectorAll('input[name="tools"][data-grant]:checked') || [])];
	  const needed = [...new Set(checked.map((input) => input.dataset.grant))];
	  const section = form?.querySelector("[data-mcp-group]");
	  const group = section?.dataset.mcpGroup || "";
	  const granted = (section?.dataset.mcpGroupGrants || "").split(" ").filter(Boolean);
	  const missing = needed.filter((grant) => !granted.includes(grant));
	  const extra = granted.filter((grant) => !needed.includes(grant));
	  const tools = group ? checked.filter((input) => missing.includes(input.dataset.grant)).map((input) => input.value) : [];
	  return {section, group, needed, missing, extra, tools, canUpdate: Boolean(section?.querySelector("[data-mcp-group-update]"))};
	};
	const listed = (items) => items.length < 3 ? items.join(" and ") : `${items.slice(0, -1).join(", ")}, and ${items.at(-1)}`;
	// Going on to Connect while the group lacks a tool's grant asks first:
	// an assistant that calls that tool gets a permission error.
	const mcpGrantGuard = (source, proceed) => {
	  if (!source?.hasAttribute("data-mcp-grant-check")) return proceed();
	  const gaps = mcpGrantGaps(source.closest("form") || source.closest("dialog")?.querySelector("form"));
	  if (gaps.tools.length === 0) return proceed();
	  const grants = gaps.missing.length === 1 ? "it" : "them";
	  const calls = gaps.tools.length < 3 ? gaps.tools.join(" or ") : `${gaps.tools.slice(0, -1).join(", ")}, or ${gaps.tools.at(-1)}`;
	  const fix = gaps.canUpdate ? `Use Update Group on this step to add ${grants}, or fix it later in Edit Setup.` : `Ask an administrator to add ${grants} to ${gaps.group}.`;
	  confirmAction(`${gaps.group} lacks ${listed(gaps.missing)}, so an assistant that calls ${calls} gets a permission error. ${fix}`, {
		title: gaps.tools.length === 1 ? "A tool won't work" : "Some tools won't work", action: "Continue Anyway", cancel: "Go Back", tone: "neutral", icon: "warning",
	  }).then((accepted) => { if (accepted) proceed(); });
	};

	// The MCP setup wizard lists the grants its checked tools need and
	// compares them with the group it made, offering Update Group when they
	// differ. The server renders the same list and sentences on open.
	document.addEventListener("change", (event) => {
	  if (!event.target.matches?.('input[name="tools"][data-grant]')) return;
	  const form = event.target.form;
	  const summary = form?.querySelector("[data-mcp-grants]");
	  if (!summary) return;
	  const badges = (grants) => grants.map((grant) => {
		const badge = document.createElement("span");
		const code = document.createElement("code");
		code.textContent = grant;
		badge.append(code);
		return badge;
	  });
	  const {section, group, needed, missing, extra} = mcpGrantGaps(form);
	  summary.replaceChildren(...badges(needed));
	  const coverage = section?.querySelector("[data-mcp-grant-coverage]");
	  if (!coverage) return;
	  let text = `${group} matches these grants.`;
	  let differ = [];
	  if (needed.length === 0) text = "Choose at least one tool.";
	  else if (!group) text = "Create a group with these grants, then make a token that uses it.";
	  else if (missing.length > 0) [text, differ] = [`${group} lacks these grants:`, missing];
	  else if (extra.length > 0) [text, differ] = [`${group} also grants these, which the tools do not need:`, extra];
	  const diff = section.querySelector("[data-mcp-grant-diff]");
	  if (diff) {
		diff.replaceChildren(...badges(differ));
		diff.hidden = differ.length === 0;
	  }
	  const line = coverage.querySelector("[data-mcp-grant-coverage-text]") || coverage;
	  line.textContent = text;
	  const outOfStep = missing.length > 0 || extra.length > 0;
	  coverage.toggleAttribute("data-matched", Boolean(group) && needed.length > 0 && !outOfStep);
	  const update = section.querySelector("[data-mcp-group-update]");
	  if (update) update.hidden = !(group && needed.length > 0 && outOfStep);
	});

	document.addEventListener("change", (event) => {
	  const owner = event.target.closest?.("[data-token-owner]");
	  if (!owner) return;
	  const dialog = owner.closest("#create-token-dialog");
	  dialog?.querySelectorAll("[data-token-group-users]").forEach((input) => {
		const assigned = input.dataset.tokenGroupUsers.split(",").filter(Boolean).includes(owner.value);
		input.disabled = !assigned;
		if (!assigned) input.checked = false;
		const label = input.closest("label");
		if (label) label.hidden = !assigned;
	  });
	  const submit = dialog?.querySelector("[data-token-submit]");
	  if (submit) submit.disabled = document.body.dataset.controlPlaneReadOnly === "true" || !dialog.querySelector('input[name="groups"]:checked:not(:disabled)');
	});

	document.addEventListener("change", (event) => {
	  if (!event.target.matches?.('#create-token-dialog input[name="groups"]')) return;
	  const dialog = event.target.closest("#create-token-dialog");
	  const submit = dialog?.querySelector("[data-token-submit]");
	  if (submit) submit.disabled = document.body.dataset.controlPlaneReadOnly === "true" || !dialog.querySelector('input[name="groups"]:checked:not(:disabled)');
	});


	const queryName = document.querySelector("[data-query-name]");
	const quickQueryDescription = document.querySelector("[data-quick-query-description]");
	const updateQueryContext = () => {
	  if (!queryName) return;
	  const domain = queryName.value.trim();
	  syncSearchClear(queryName);
	  if (quickQueryDescription) {
		quickQueryDescription.textContent = domain
		  ? `Query ${domain} for:`
		  : "Enter a domain, then select a query type";
	  }
	};

	const selectRecordType = (form, recordType) => {
	  if (!form || !recordType) return;
	  const value = form.querySelector("[data-record-type-value]");
	  const description = form.querySelector("[data-record-type-description]");
	  const more = form.querySelector("[data-record-more-types]");
	  const selectedButton = form.querySelector(`[data-record-type-choice="${CSS.escape(recordType)}"]`);
	  if (value) value.value = recordType;
	  form.querySelectorAll("[data-record-type-choice]").forEach((button) => {
		const active = button.dataset.recordTypeChoice === recordType;
		button.classList.toggle("active", active);
		button.setAttribute("aria-pressed", String(active));
	  });
	  if (more) more.value = selectedButton ? "" : recordType;
	  if (description) {
		description.textContent = selectedButton?.dataset.recordDescription || more?.selectedOptions?.[0]?.dataset.description || "";
	  }
	  form.querySelectorAll("[data-record-fields]").forEach((panel) => {
		const active = panel.dataset.recordFields === recordType;
		panel.hidden = !active;
		panel.querySelectorAll("input, select, textarea").forEach((field) => { field.disabled = !active; });
	  });
	  const comments = form.querySelector("[data-record-comments]");
	  if (comments) {
		comments.hidden = recordType === "NS";
		comments.querySelector("input")?.toggleAttribute("disabled", recordType === "NS");
	  }
	};
	queryName?.addEventListener("input", updateQueryContext);

	updateQueryContext();

	  const applyTheme = (theme) => {
		const selected = ["light", "dark"].includes(theme) ? theme : "system";
		localStorage.setItem(themeKey, selected);
		document.documentElement.classList.toggle("dark", selected === "dark" || (selected === "system" && systemDark()));
		document.querySelectorAll("[data-theme-value]").forEach((button) => {
		  const active = button.dataset.themeValue === selected;
		  button.classList.toggle("active", active);
		  button.setAttribute("aria-checked", String(active));
		  button.tabIndex = active ? 0 : -1;
		});
	  };
	  document.querySelectorAll("[data-theme-value]").forEach((button) => {
		button.addEventListener("click", () => {
		  applyTheme(button.dataset.themeValue);
		  announce(`${button.textContent.trim()} theme selected`);
		});
		button.addEventListener("keydown", (event) => {
		  if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(event.key)) return;
		  event.preventDefault();
		  const options = [...button.closest("[role=radiogroup]").querySelectorAll("[data-theme-value]")];
		  const current = options.indexOf(button);
		  let index = current;
		  if (event.key === "Home") index = 0;
		  else if (event.key === "End") index = options.length - 1;
		  else index = (current + (["ArrowRight", "ArrowDown"].includes(event.key) ? 1 : -1) + options.length) % options.length;
		  applyTheme(options[index].dataset.themeValue);
		  options[index].focus();
		});
	  });
	  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
		if (currentTheme() === "system") applyTheme("system");
	  });
	  applyTheme(currentTheme());

	  // Keep the cache explainer expanded on desktop while reclaiming the
	  // vertical space on phones. Refreshing or flushing the cache swaps the
	  // whole cache fragment, so reapply the responsive default after swaps.
	  const cacheExplainerMedia = window.matchMedia("(max-width: 767px)");
	  const syncCacheExplainer = () => {
	    const explainer = document.querySelector("[data-cache-explainer]");
	    if (!explainer) return;
	    explainer.open = !cacheExplainerMedia.matches && !bookPageOpen();
	  };
	  syncCacheExplainer();
	  cacheExplainerMedia.addEventListener("change", syncCacheExplainer);
	  document.body.addEventListener("htmx:after:swap", (event) => {
	    if (event.detail?.ctx?.target?.id === "cache-content") syncCacheExplainer();
	  });

	  document.querySelectorAll("[data-account-menu]").forEach((menu) => {
		const trigger = menu.querySelector("[data-account-trigger]");
		const popover = menu.querySelector("[data-account-popover]");
		if (!trigger || !popover) return;
		const {open, close, toggle} = createPopover(menu, popover, [trigger], {escape: true});
		trigger.addEventListener("click", toggle);
		trigger.addEventListener("keydown", (event) => {
		  if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
		  event.preventDefault();
		  if (popover.hidden) open();
		  const controls = [...popover.querySelectorAll('a[href], button:not([disabled]):not([tabindex="-1"])')];
		  (event.key === "ArrowDown" ? controls[0] : controls.at(-1))?.focus();
		});
		popover.addEventListener("keydown", (event) => {
		  if (event.target.closest("[role=radiogroup]") || !["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
		  const controls = [...popover.querySelectorAll('a[href], button:not([disabled]):not([tabindex="-1"])')];
		  const current = controls.indexOf(event.target.closest("a, button"));
		  if (current < 0) return;
		  event.preventDefault();
		  let index = event.key === "Home" ? 0 : event.key === "End" ? controls.length - 1 : current + (event.key === "ArrowDown" ? 1 : -1);
		  controls[(index + controls.length) % controls.length]?.focus();
		});
		menu.addEventListener("focusout", () => window.setTimeout(() => {
		  if (!menu.contains(document.activeElement)) close();
		}));
	  });

	// The collapsed sidebar hides nav labels, so hover and focus get a floating
	// label instead. It is positioned here because the scrolling nav column
	// clips anything drawn beside it.
	const sidebarTooltip = (() => {
	  const sidebar = document.getElementById("app-sidebar");
	  let bubble = null;
	  let anchor = null;
	  const available = () => document.documentElement.classList.contains("sidebar-collapsed") &&
		!window.matchMedia("(max-width: 767px)").matches;
	  const hide = () => {
		bubble?.remove();
		bubble = null;
		anchor = null;
	  };
	  const show = (target) => {
		const label = target?.dataset.tooltip?.trim();
		if (!label || !available()) { hide(); return; }
		if (anchor === target) return;
		hide();
		anchor = target;
		bubble = document.createElement("div");
		bubble.className = "sidebar-tooltip";
		bubble.setAttribute("role", "tooltip");
		bubble.textContent = label;
		document.body.append(bubble);
		const rect = target.getBoundingClientRect();
		const top = rect.top + rect.height / 2 - bubble.offsetHeight / 2;
		bubble.style.left = `${rect.right + 8}px`;
		bubble.style.top = `${Math.max(8, Math.min(top, window.innerHeight - bubble.offsetHeight - 8))}px`;
	  };
	  const track = (event) => show(event.target.closest?.("[data-tooltip]"));
	  if (sidebar) {
		sidebar.addEventListener("mouseover", track);
		sidebar.addEventListener("focusin", track);
		sidebar.addEventListener("mouseleave", hide);
		sidebar.addEventListener("focusout", hide);
		sidebar.addEventListener("click", hide);
		sidebar.querySelector(".nav")?.addEventListener("scroll", hide, { passive: true });
		window.addEventListener("resize", hide);
		document.addEventListener("keydown", (event) => { if (event.key === "Escape") hide(); });
	  }
	  return { hide };
	})();

	// A scrolling box fades at an edge with more to read past it, so a list
	// or text that runs on says so without a scrollbar.
	const updateScrollFade = (element) => {
	  const scrollable = element.scrollHeight > element.clientHeight + 2;
	  const hasMoreAbove = scrollable && element.scrollTop > 2;
	  const hasMoreBelow = scrollable && element.scrollTop + element.clientHeight < element.scrollHeight - 2;
	  element.dataset.scrollFadeTop = String(hasMoreAbove);
	  element.dataset.scrollFadeBottom = String(hasMoreBelow);
	  const hint = element.parentElement?.querySelector(":scope > .scroll-fade-hint");
	  if (hint) hint.dataset.visible = String(hasMoreBelow);
	  return hasMoreBelow;
	};
	const updateSidebarNavScrollHint = () => {
	  const nav = document.querySelector(".nav");
	  const hint = document.querySelector(".sidebar-nav-hint");
	  if (!nav || !hint) return;
	  hint.dataset.visible = String(updateScrollFade(nav));
};
	// Other boxes that fade, such as release notes, measure when they scroll
	// and whenever their size changes, which includes their dialog opening.
	const scrollFadeSizes = window.ResizeObserver ? new ResizeObserver((entries) => entries.forEach((entry) => updateScrollFade(entry.target))) : null;
	const watchScrollFades = (root = document) => {
	  const found = [...(root.querySelectorAll?.("[data-scroll-fade]") || [])];
	  if (root.matches?.("[data-scroll-fade]")) found.push(root);
	  found.forEach((element) => {
		if (element.dataset.scrollFadeWatched === "true") return;
		element.dataset.scrollFadeWatched = "true";
		element.addEventListener("scroll", () => updateScrollFade(element), { passive: true });
		scrollFadeSizes?.observe(element);
		updateScrollFade(element);
	  });
	};
	watchScrollFades();
	// Panels arrive by htmx swaps and by the page's own inserts alike.
	new MutationObserver((changes) => changes.forEach((change) => change.addedNodes.forEach((node) => {
	  if (node.nodeType === Node.ELEMENT_NODE) watchScrollFades(node);
	}))).observe(document.body, { childList: true, subtree: true });
	// The page the sidebar marks as current stays in sight. A list too tall
	// for the window scrolls to it, clear of the fades its scroll padding
	// leaves room for at either edge.
	const revealActiveNavItem = () => {
	  const nav = document.querySelector(".nav");
	  const active = nav?.querySelector(".nav-item.active");
	  if (!nav || !active) return;
	  const clearance = parseFloat(getComputedStyle(nav).scrollPaddingTop) || 0;
	  const view = nav.getBoundingClientRect();
	  const item = active.getBoundingClientRect();
	  if (item.bottom > view.bottom - clearance) nav.scrollTop += item.bottom - view.bottom + clearance;
	  else if (item.top < view.top + clearance) nav.scrollTop -= view.top + clearance - item.top;
	};
	const settleSidebarNav = () => {
	  revealActiveNavItem();
	  updateSidebarNavScrollHint();
	};
	const sidebarNav = document.querySelector(".nav");
	if (sidebarNav && !document.querySelector(".sidebar-nav-hint")) {
	  const navWrap = document.createElement("div");
	  navWrap.className = "sidebar-nav-wrap";
	  sidebarNav.parentNode?.insertBefore(navWrap, sidebarNav);
	  navWrap.append(sidebarNav);
	  const hint = document.createElement("div");
	  hint.className = "sidebar-nav-hint";
	  hint.setAttribute("aria-hidden", "true");
	  const profileChevron = document.querySelector(".user-action .nav-icon");
	  if (profileChevron) hint.append(profileChevron.cloneNode(true));
	  navWrap.append(hint);
}
	sidebarNav?.addEventListener("scroll", updateSidebarNavScrollHint, { passive: true });
	window.addEventListener("resize", updateSidebarNavScrollHint);
	settleSidebarNav();

	const syncSidebarToggleState = () => {
	  const mobile = window.matchMedia("(max-width: 767px)").matches;
	  const collapsed = document.documentElement.classList.contains("sidebar-collapsed");
	  const mobileOpen = document.documentElement.classList.contains("sidebar-mobile-open");
	  const sidebar = document.getElementById("app-sidebar");
	  const main = document.getElementById("main-content");
	  const mobileToggle = document.querySelector("[data-mobile-header] [data-sidebar-toggle]");
	  document.documentElement.classList.toggle("sidebar-mobile-open", mobile && mobileOpen);
	  window.requestAnimationFrame(settleSidebarNav);
	  // Offscreen navigation must leave the tab order and accessibility tree.
	  // Keep this in the shared sync path so initial load and resizing agree.
	  const returnToPage = mobile && !mobileOpen && sidebar?.contains(document.activeElement);
	  if (main) main.inert = mobile && mobileOpen;
	  if (sidebar) sidebar.inert = mobile && !mobileOpen;
	  if (returnToPage) mobileToggle?.focus();
	  if (!mobile && document.activeElement === mobileToggle) {
	    document.querySelector("#primary-navigation [aria-current=page], #primary-navigation a")?.focus();
	  }
	  document.querySelectorAll(".sidebar-collapse, .sidebar-rail").forEach((button) => {
		const label = mobile ? (mobileOpen ? "Close navigation" : "Open navigation") : (collapsed ? "Expand sidebar" : "Collapse sidebar");
		button.setAttribute("aria-label", label);
		button.setAttribute("aria-expanded", String(mobile ? mobileOpen : !collapsed));
		if (button.classList.contains("sidebar-rail")) button.removeAttribute("title");
		else button.title = label;
	  });
	  document.querySelectorAll("[data-mobile-header] [data-sidebar-toggle]").forEach((button) => {
		button.setAttribute("aria-expanded", String(mobile && mobileOpen));
		button.setAttribute("aria-label", mobileOpen ? "Close navigation" : "Open navigation");
	  });
	};
	syncSidebarToggleState();
	// The one way the phone drawer opens or closes, whether by the menu
	// button or a swipe. Opening moves focus into the drawer: a keyboard lands
	// on the current page's link, while a tap or swipe parks focus on the
	// drawer itself, so no link lights up under a finger and Tab still starts
	// inside the navigation.
	const setMobileSidebarOpen = (open, {keyboard = false} = {}) => {
	  document.documentElement.classList.toggle("sidebar-mobile-open", open);
	  syncSidebarToggleState();
	  if (!open) return;
	  if (keyboard) {
		document.querySelector("#primary-navigation [aria-current=page], #primary-navigation a")?.focus();
		return;
	  }
	  const sidebar = document.getElementById("app-sidebar");
	  if (!sidebar) return;
	  sidebar.tabIndex = -1;
	  sidebar.focus({preventScroll: true});
	};
	  document.querySelectorAll("[data-sidebar-toggle]").forEach((button) => {
      button.addEventListener("click", (event) => {
        if (window.matchMedia("(max-width: 767px)").matches) {
		  // A click from Enter or Space carries no pointer press count.
		  setMobileSidebarOpen(!document.documentElement.classList.contains("sidebar-mobile-open"), {keyboard: event.detail === 0});
          return;
        }
		// In book mode this closes or opens the book.
		const collapsed = document.documentElement.classList.toggle("sidebar-collapsed");
		localStorage.setItem(sidebarKey, String(collapsed));
		sidebarTooltip.hide();
		syncSidebarToggleState();
      });
    });

    document.querySelectorAll(".sidebar a").forEach((link) => {
      link.addEventListener("click", () => {
        document.documentElement.classList.remove("sidebar-mobile-open");
		syncSidebarToggleState();
      });
    });

	document.addEventListener("keydown", (event) => {
	  if (!window.matchMedia("(max-width: 767px)").matches || !document.documentElement.classList.contains("sidebar-mobile-open")) return;
	  const sidebar = document.getElementById("app-sidebar");
	  const controls = [...sidebar?.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])') || []]
		.filter((control) => !control.closest("[hidden]") && control.getClientRects().length > 0 && getComputedStyle(control).visibility !== "hidden");
	  if (event.key === "Escape") {
		event.preventDefault();
		document.documentElement.classList.remove("sidebar-mobile-open");
		syncSidebarToggleState();
		document.querySelector("[data-mobile-header] [data-sidebar-toggle]")?.focus();
		return;
	  }
	  if (event.key !== "Tab" || controls.length === 0) return;
	  const first = controls[0];
	  const last = controls.at(-1);
	  if (event.shiftKey && (document.activeElement === first || document.activeElement === sidebar)) { event.preventDefault(); last.focus(); }
	  else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
	});
	window.addEventListener("resize", () => {
	  if (window.matchMedia("(max-width: 767px)").matches) { syncSidebarToggleState(); return; }
	  document.documentElement.classList.remove("sidebar-mobile-open");
	  syncSidebarToggleState();
	});

	// Closing a modal leaves the page where it was when the modal opened.
	// Freezing the root for a modal costs iOS Safari its scroll position, so
	// on a phone the page came back at the top. The position is taken as the
	// first dialog opens and put back as the last one closes. Watching the
	// open attribute does both before the browser lays out the change, and
	// before anything a close sets off afterwards, such as the command palette
	// scrolling to what was picked.
	// While it is open the body is pinned where the page was, so iOS has no
	// document left to scroll the modal away with.
	(() => {
	  const root = document.documentElement;
	  const anyOpen = () => document.querySelector("dialog[open]") !== null;
	  let saved = null;
	  const lock = () => {
		saved = { x: window.scrollX, y: window.scrollY };
		root.style.setProperty("--modal-scroll-top", `${-saved.y}px`);
		root.classList.add("modal-scroll-lock");
	  };
	  if (anyOpen()) lock();
	  new MutationObserver(() => {
		const open = anyOpen();
		if (open && !saved) lock();
		if (open || !saved) return;
		const { x, y } = saved;
		saved = null;
		root.classList.remove("modal-scroll-lock");
		root.style.removeProperty("--modal-scroll-top");
		window.scrollTo({ left: x, top: y, behavior: "instant" });
	  // childList too: htmx can swap out a dialog that is still open, or swap
	  // one in already open, and neither touches the open attribute. Without
	  // it the lock stayed on and the page could not scroll.
	  }).observe(document.body, { attributes: true, attributeFilter: ["open"], childList: true, subtree: true });
	})();

	// The page behind a modal stays put under a finger. The stylesheet's
	// overflow: hidden on the root covers wheels and trackpads, but iOS Safari
	// still scrolls the document by touch, and once it does the toolbar
	// collapses and the drawer slides away with the page. A touch move is
	// refused unless it lands in something inside the modal that can still
	// scroll the way the finger is going. A scroller already at that edge
	// would hand the gesture on to the page, so it counts as one that can't.
	(() => {
	  // forward is a finger moving up or left, which scrolls toward the end.
	  const scrolls = (element, vertical, forward) => {
		const style = getComputedStyle(element);
		const overflow = vertical ? style.overflowY : style.overflowX;
		if (overflow !== "auto" && overflow !== "scroll") return false;
		const [position, size, view] = vertical
		  ? [element.scrollTop, element.scrollHeight, element.clientHeight]
		  : [Math.abs(element.scrollLeft), element.scrollWidth, element.clientWidth];
		if (size <= view + 1) return false;
		return forward ? position + view < size - 1 : position > 0;
	  };
	  const ownsScroll = (target, dialog, vertical, forward) => {
		for (let element = target; element && element !== dialog.parentElement; element = element.parentElement) {
		  if (scrolls(element, vertical, forward)) return true;
		  if (element === dialog) break;
		}
		return false;
	  };
	  let start = null;
	  document.addEventListener("touchstart", (event) => {
		const touch = event.touches[0];
		start = touch ? { x: touch.clientX, y: touch.clientY } : null;
	  }, { passive: true });
	  document.addEventListener("touchmove", (event) => {
		if (!event.cancelable || event.touches.length !== 1 || !start) return;
		const modal = [...document.querySelectorAll("dialog[open]")].find((dialog) => dialog.matches(":modal"));
		if (!modal) return;
		const target = event.target instanceof Element ? event.target : null;
		const inside = target && modal.contains(target) ? target : null;
		// Text fields and range inputs own their drags.
		if (inside?.closest("input, textarea, select, [contenteditable]")) return;
		const touch = event.touches[0];
		const dx = touch.clientX - start.x;
		const dy = touch.clientY - start.y;
		const vertical = Math.abs(dy) >= Math.abs(dx);
		if (!inside || !ownsScroll(inside, modal, vertical, (vertical ? dy : dx) < 0)) event.preventDefault();
	  }, { passive: false });
	})();

	// On phones a drag to the right anywhere on the page pulls the drawer out
	// with the finger, as Slack and Discord do. It never claims the screen
	// edge: iOS Safari plays its back gesture there before the page hears of
	// it. Vertical scrolls, sideways scrollers, charts, fields, menus, and
	// dialogs keep their own gestures.
	(() => {
	  const phone = window.matchMedia("(max-width: 767px)");
	  const sidebar = document.getElementById("app-sidebar");
	  const scrim = document.querySelector(".sidebar-scrim");
	  if (!sidebar || !scrim) return;
	  const root = document.documentElement;
	  const slop = 14;
	  const exempt = "#app-sidebar, dialog, [role=dialog], [role=menu], [role=listbox], [data-menu], input, textarea, select, [contenteditable]";
	  // An element that scrolls sideways, or that takes horizontal touches for
	  // itself (a chart scrubs with touch-action: pan-y), keeps the drag.
	  const ownsSideways = (target) => {
		for (let element = target; element && element !== document.body; element = element.parentElement) {
		  const style = getComputedStyle(element);
		  if ((style.overflowX === "auto" || style.overflowX === "scroll") && element.scrollWidth > element.clientWidth + 2) return true;
		  if (style.touchAction !== "auto" && style.touchAction !== "manipulation") return true;
		}
		return false;
	  };
	  let gesture = null;
	  const reset = () => {
		root.classList.remove("sidebar-dragging");
		sidebar.style.removeProperty("transform");
		scrim.style.removeProperty("display");
		scrim.style.removeProperty("opacity");
	  };
	  document.addEventListener("touchstart", (event) => {
		gesture = null;
		if (!phone.matches || event.touches.length !== 1 || root.classList.contains("sidebar-mobile-open")) return;
		const target = event.target instanceof Element ? event.target : null;
		if (!target || target.closest(exempt) || document.querySelector("dialog[open]") || ownsSideways(target)) return;
		const touch = event.touches[0];
		gesture = { x: touch.clientX, y: touch.clientY, width: sidebar.offsetWidth || 256, dragging: false, progress: 0, samples: [] };
	  }, { passive: true });
	  document.addEventListener("touchmove", (event) => {
		if (!gesture) return;
		if (event.touches.length !== 1) { if (gesture.dragging) reset(); gesture = null; return; }
		const touch = event.touches[0];
		const dx = touch.clientX - gesture.x;
		const dy = touch.clientY - gesture.y;
		if (!gesture.dragging) {
		  if (Math.abs(dy) > 10 && Math.abs(dy) > Math.abs(dx)) { gesture = null; return; }
		  if (dx < slop || dx < Math.abs(dy) * 1.5) return;
		  // Once the browser has started scrolling it won't hand the touch back.
		  if (!event.cancelable) { gesture = null; return; }
		  gesture.dragging = true;
		  root.classList.add("sidebar-dragging");
		  scrim.style.display = "block";
		}
		event.preventDefault();
		gesture.progress = Math.min(1, Math.max(0, (dx - slop) / gesture.width));
		sidebar.style.transform = `translateX(${(gesture.progress - 1) * 100}%)`;
		scrim.style.opacity = String(gesture.progress);
		const now = event.timeStamp;
		gesture.samples.push({ x: touch.clientX, t: now });
		while (gesture.samples.length > 2 && now - gesture.samples[0].t > 100) gesture.samples.shift();
	  }, { passive: false });
	  const release = () => {
		if (!gesture?.dragging) { gesture = null; return; }
		const { progress, samples } = gesture;
		gesture = null;
		// Speed over the last tenth of a second, so a slow drag that ends in a
		// flick still opens and a fast start that stalls does not.
		const first = samples[0];
		const last = samples.at(-1);
		const speed = last && last.t > first.t ? (last.x - first.x) / (last.t - first.t) : 0;
		const open = progress > 1 / 3 || speed > 0.6;
		if (open) {
		  // The scrim fades on from where the finger left it instead of
		  // replaying its entrance from nothing.
		  scrim.style.animation = "none";
		  scrim.style.transition = "opacity 150ms ease-out";
		}
		reset();
		if (open) {
		  scrim.style.opacity = String(progress);
		  window.requestAnimationFrame(() => window.requestAnimationFrame(() => {
			scrim.style.removeProperty("opacity");
			window.setTimeout(() => { scrim.style.removeProperty("animation"); scrim.style.removeProperty("transition"); }, 160);
		  }));
		}
		setMobileSidebarOpen(open);
	  };
	  document.addEventListener("touchend", release, { passive: true });
	  document.addEventListener("touchcancel", release, { passive: true });
	})();

    // On phones the header sticks to the top, so it would eat screen space on
    // every long page. It slides away while scrolling down and comes straight
    // back on the first scroll up, keeping navigation one gesture away.
    (() => {
      const header = document.querySelector("[data-mobile-header]");
      if (!header) return;
      const hiddenClass = "mobile-header-hidden";
      // Small moves are rubber-band jitter, not a change of direction.
      const threshold = 8;
      let previous = Math.max(0, window.scrollY);
      let queued = false;
      const reveal = () => document.documentElement.classList.remove(hiddenClass);
      const update = () => {
        queued = false;
        // A modal pins the page at the top of the document; the page hasn't
        // moved, so the header stays as it was.
        if (document.documentElement.classList.contains("modal-scroll-lock")) return;
        const current = Math.max(0, window.scrollY);
        // Anything still behind the header stays visible, so a page shorter
        // than the viewport can never leave the header stuck off screen.
        if (current <= header.offsetHeight) {
          previous = current;
          reveal();
          return;
        }
        const delta = current - previous;
        if (Math.abs(delta) < threshold) return;
        previous = current;
        document.documentElement.classList.toggle(hiddenClass, delta > 0);
      };
      window.addEventListener("scroll", () => {
        if (queued) return;
        queued = true;
        window.requestAnimationFrame(update);
      }, { passive: true });
      window.addEventListener("resize", reveal);
      document.querySelectorAll("[data-sidebar-toggle]").forEach((button) => {
        button.addEventListener("click", reveal);
      });
    })();

    // Safari gives pages pull to refresh, but a console added to the Home
    // Screen opens without it. There the same gesture is drawn here: pulling
    // down from the top of the page brings a chip down with the finger, and
    // letting go once it has turned all the way reloads the page.
    (() => {
      const standalone = window.navigator.standalone === true || window.matchMedia("(display-mode: standalone)").matches;
      if (!standalone) return;
      // The chip travels half as far as the finger, like the page's own
      // rubber band, and reloads once it has come this far down.
      const trigger = 72;
      const maximum = 112;
      const restingOffset = -48;
      let pull = null;
      const indicator = () => document.querySelector("[data-pull-refresh]");
      // The chip rests tucked under the bars stuck to the top of the page and
      // slides out from beneath them, following them as the page bounces.
      const anchor = () => Math.max(0, ...Array.from(
        document.querySelectorAll("[data-mobile-header], .replica-read-only-banner"),
        (bar) => bar.getBoundingClientRect().bottom,
      ));
      const place = (chip, travel) => {
        const progress = Math.min(1, travel / trigger);
        chip.style.opacity = String(progress);
        chip.style.transform = `translate3d(0, ${anchor() + restingOffset + travel}px, 0) rotate(${progress * 270}deg)`;
        chip.classList.toggle("is-ready", travel >= trigger);
      };
      const settle = (chip) => {
        chip.classList.remove("is-ready");
        chip.classList.add("is-settling");
        place(chip, 0);
        window.setTimeout(() => {
          if (pull) return;
          chip.classList.remove("is-active", "is-settling");
          chip.style.removeProperty("opacity");
          chip.style.removeProperty("transform");
        }, 180);
      };
      // A finger that starts inside a list scrolled away from its own top is
      // scrolling that list back up, not asking for a reload.
      const insideScrolledArea = (target) => {
        for (let element = target instanceof Element ? target : null; element && element !== document.body; element = element.parentElement) {
          if (element.scrollTop > 0) return true;
        }
        return false;
      };
      const blocked = () => document.documentElement.classList.contains("sidebar-mobile-open") ||
        document.querySelector("dialog[open]") !== null;
      document.addEventListener("touchstart", (event) => {
        pull = null;
        const chip = indicator();
        if (!chip || chip.classList.contains("is-refreshing") || event.touches.length !== 1) return;
        if (window.scrollY > 0 || blocked() || insideScrolledArea(event.target)) return;
        const touch = event.touches[0];
        pull = { chip, startX: touch.clientX, startY: touch.clientY, travel: 0, decided: false };
      }, { passive: true });
      document.addEventListener("touchmove", (event) => {
        if (!pull) return;
        const touch = event.touches[0];
        const dx = touch.clientX - pull.startX;
        const dy = touch.clientY - pull.startY;
        // The first real move decides the gesture: sideways swipes and upward
        // scrolls are left alone for the rest of the touch.
        if (!pull.decided) {
          if (Math.abs(dx) < 6 && Math.abs(dy) < 6) return;
          if (dy <= 0 || Math.abs(dx) > dy) { pull = null; return; }
          pull.decided = true;
          pull.chip.classList.remove("is-settling");
          pull.chip.classList.add("is-active");
        }
        if (window.scrollY > 0) {
          const { chip } = pull;
          pull = null;
          settle(chip);
          return;
        }
        pull.travel = Math.min(maximum, Math.max(0, dy / 2));
        place(pull.chip, pull.travel);
      }, { passive: true });
      const release = () => {
        if (!pull) return;
        const { chip, travel, decided } = pull;
        pull = null;
        if (!decided) return;
        if (travel < trigger) { settle(chip); return; }
        chip.classList.remove("is-ready");
        chip.classList.add("is-settling", "is-refreshing");
        chip.style.opacity = "1";
        chip.style.transform = `translate3d(0, ${anchor() + restingOffset + trigger}px, 0) rotate(270deg)`;
        // Let the spinner show before the page goes away.
        window.setTimeout(() => window.location.reload(), 150);
      };
      document.addEventListener("touchend", release, { passive: true });
      document.addEventListener("touchcancel", () => {
        if (!pull) return;
        const { chip, decided } = pull;
        pull = null;
        if (decided) settle(chip);
      }, { passive: true });
    })();

	const routedDialogPath = (value) => new URL(value, window.location.origin).pathname;
	const resetTokenDialog = (dialog) => {
	  if (dialog?.id !== "create-token-dialog" || dialog.dataset.tokenCreated !== "true") return;
	  dialog.querySelector("form")?.reset();
	  dialog.querySelector("[data-token-fields]")?.removeAttribute("hidden");
	  dialog.querySelector("[data-token-submit]")?.removeAttribute("hidden");
	  const close = dialog.querySelector("[data-token-close]");
	  if (close) (close.querySelector("span") ?? close).textContent = "Cancel";
	  const result = dialog.querySelector("#api-token-result");
	  if (result) result.textContent = "The token secret will be shown once.";
	  delete dialog.dataset.tokenCreated;
	};
	const setupRoutedDialog = (dialog) => {
	  if (!(dialog?.dataset.dialogUrl || dialog?.dataset.drawerRoute) || dialog.dataset.dialogRouteReady === "true") return;
	  dialog.dataset.dialogRouteReady = "true";
	  dialog.addEventListener("close", () => {
		// A drawer closed to bring back the one beneath it leaves the address
		// to the drawer that opens next.
		if (dialog.sableStacking) {
		  dialog.sableStacking = false;
		  return;
		}
		if (!dialog.dataset.dialogUrl || window.location.pathname !== routedDialogPath(dialog.dataset.dialogUrl)) return;
		const baseURL = dialog.dataset.dialogBaseUrl;
		if (!baseURL) return;
		if (window.history.state?.sableDialog === dialog.id) {
		  window.history.back();
		} else {
		  window.history.replaceState(null, "", baseURL);
		}
	  });
	};
	const showRoutedDialog = (dialog, pushURL = false, returnFocus = document.activeElement) => {
	  if (!dialog) return;
	  setupDialogAccessibility(dialog);
	  if (returnFocus && returnFocus !== document.body && !dialog.contains(returnFocus)) dialog.sableReturnFocus = returnFocus;
	  resetTokenDialog(dialog);
	  setupRoutedDialog(dialog);
	  setupDialogTabs(dialog);
	  // A drawer opened before it has a record, such as Check a Domain asking
	  // for a domain, has no address for the page to keep it in step with.
	  if (dialog.dataset.drawerRoute) dialog.sableUnrouted = !pushURL && drawerRecord(dialog, window.location.pathname) === null;
	  if (!dialog.open) {
		dialog.sableResetDialogTabs?.();
		dialog.showModal();
	  }
	  if (pushURL && dialog.dataset.dialogUrl) {
		const nextPath = routedDialogPath(dialog.dataset.dialogUrl);
		if (window.location.pathname !== nextPath) {
		  window.history.pushState({sableDialog: dialog.id}, "", dialog.dataset.dialogUrl);
		}
	  }
	  const initial = dialog.querySelector("[autofocus]:not([disabled])") ||
		dialog.querySelector('input:not([type="hidden"]):not(.sr-only):not([disabled]), textarea:not([disabled]), select:not([disabled])') ||
		dialog.querySelector('button:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])');
	  initial?.focus();
	  dialog.querySelector("[data-token-owner]")?.dispatchEvent(new Event("change", {bubbles: true}));
	  if (dialog.id === "create-user-dialog") dialog.querySelector('input[name="roles"]')?.dispatchEvent(new Event("change", {bubbles: true}));
	};
	// A refused save puts its error in a notice at the top of the dialog's
	// form, while on a phone the operator is down by the Save button. Bring
	// the error into view wherever a swap lands one inside an open dialog.
	const revealDialogError = (event) => {
	  // HX-Retarget leaves the target as the selector the server sent.
	  const target = event.detail?.ctx?.target;
	  const swapped = typeof target === "string" ? document.querySelector(target) : target;
	  if (!swapped?.closest?.("dialog[open]")) return;
	  const error = swapped.matches("[role='alert']") ? swapped : swapped.querySelector("[role='alert']");
	  if (!error || error.checkVisibility?.() === false) return;
	  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
	  // The card animates in from below; measure its static region instead, or
	  // the scroll stops short by the animation's offset and clips the card.
	  (error.closest(".toast-region") ?? error).scrollIntoView({block: "nearest", behavior: reduced ? "auto" : "smooth"});
	};
	document.addEventListener("htmx:after:swap", revealDialogError);
	// A closed dialog forgets its refused save, so it opens again without the
	// old error. Close doesn't bubble; capturing it here covers every dialog
	// and every way one closes.
	document.addEventListener("close", (event) => {
	  if (!(event.target instanceof HTMLDialogElement)) return;
	  event.target.querySelectorAll(".rule-set-notice, .dhcp-form-notice, .alert-destination-notice").forEach((notice) => notice.replaceChildren());
	}, true);
	const showQueryDetail = (row) => {
	  const dialog = document.getElementById("query-detail-dialog");
	  if (!row || !dialog) return;
	  // The panel may hold a query an address loaded, or the stand-in for one
	  // that aged out; a row fills the blank panel.
	  const content = dialog.querySelector("#query-detail-content");
	  const blank = document.getElementById("query-detail-blank");
	  if (content && blank?.content && !content.querySelector("[data-query-detail-source]")) {
		content.replaceChildren(blank.content.cloneNode(true));
	  }
	  const values = {
		name: row.dataset.queryDetailName,
		time: row.dataset.queryDetailTime,
		client: row.dataset.queryDetailClient,
		type: row.dataset.queryDetailType,
		protocol: row.dataset.queryDetailProtocol,
		duration: row.dataset.queryDetailDuration,
	  };
	  dialog.querySelectorAll("[data-query-detail-value]").forEach((target) => {
		target.textContent = values[target.dataset.queryDetailValue] || "—";
	  });
	  const source = row.dataset.queryDetailSource || "";
	  const sourceBadge = dialog.querySelector("[data-query-detail-source]");
	  const knownSources = new Set(["authoritative", "upstream", "cache", "blocked", "local", "error"]);
	  sourceBadge.textContent = row.dataset.queryDetailSourceLabel || "—";
	  sourceBadge.className = `source-pill${knownSources.has(source) ? ` source-${source}` : ""}`;
	  const statusBadge = dialog.querySelector("[data-query-detail-status]");
	  statusBadge.textContent = row.dataset.queryDetailStatusLabel || "—";
	  const statusClass = ["success", "warning", "error"].find((name) => row.querySelector(".rcode")?.classList.contains(name)) || "error";
	  statusBadge.className = `rcode ${statusClass}`;
	  const answers = (row.dataset.queryDetailAnswers || "").split("\n").filter(Boolean);
	  const answerList = dialog.querySelector("[data-query-detail-answers]");
	  answerList.replaceChildren();
	  (answers.length ? answers : ["—"]).forEach((answer) => {
		const item = document.createElement(answers.length ? "code" : "span");
		item.textContent = answer;
		answerList.append(item);
	  });
	  const explainAvailable = row.dataset.queryDetailExplainAvailable === "true";
	  const explainPath = dialog.querySelector("[data-query-detail-explain-path]");
	  const explainLegacy = dialog.querySelector("[data-query-detail-explain-legacy]");
	  const explainSummary = dialog.querySelector("[data-query-detail-explain-summary]");
	  if (explainPath) explainPath.hidden = !explainAvailable;
	  if (explainLegacy) explainLegacy.hidden = explainAvailable;
	  if (explainSummary) {
		explainSummary.textContent = row.dataset.queryDetailExplainSummary || "See how Sable handled this query.";
		explainSummary.hidden = !explainAvailable;
	  }
	  const decisionSteps = {
		policy: [row.dataset.queryDetailPolicyLabel, row.dataset.queryDetailPolicyDetail],
		cache: [row.dataset.queryDetailCacheLabel, ""],
		resolver: [row.dataset.queryDetailResolverLabel, row.dataset.queryDetailResolverDetail],
		dnssec: [row.dataset.queryDetailDnssecLabel, ""],
	  };
	  Object.entries(decisionSteps).forEach(([name, [label, detail]]) => {
		const step = dialog.querySelector(`[data-query-decision-step="${name}"]`);
		if (!step) return;
		step.hidden = !label;
		step.querySelector("[data-query-decision-label]").textContent = label || "";
		const detailTarget = step.querySelector("[data-query-decision-detail]");
		detailTarget.textContent = detail || "";
		detailTarget.hidden = !detail;
	  });
	  const domain = row.dataset.queryDetailName || "";
	  dialog.querySelectorAll("[data-query-detail-domain]").forEach((input) => { input.value = domain; });
	  const policyActions = dialog.querySelector("[data-query-detail-policy-actions]");
	  if (policyActions) policyActions.hidden = !domain;
	  const watchAction = dialog.querySelector("[data-query-detail-watch]");
	  if (watchAction) {
		const watch = new URLSearchParams({tab: "alerts", watch_domain: domain});
		if (row.dataset.queryDetailClient) watch.set("watch_client", row.dataset.queryDetailClient);
		watchAction.href = `/settings?${watch}`;
		watchAction.setAttribute("aria-label", `Watch ${domain}`);
	  }
	  // A device in a rule set can have the domain blocked or allowed for just
	  // that rule set or for everyone, from a split button that offers what
	  // applies. Allowing everywhere can't beat a rule set's own block; the
	  // rule set's own allowed domains can.
	  const ruleSet = row.dataset.queryDetailRuleSet || "";
	  const applies = {
		block: {"rule-set": source !== "blocked", everyone: source !== "blocked"},
		allow: {"rule-set": source === "blocked", everyone: row.dataset.queryDetailRuleSetBlock !== "true"},
	  };
	  dialog.querySelector("[data-query-policy-row]")?.classList.toggle("scoped", Boolean(ruleSet));
	  dialog.querySelectorAll("[data-query-policy-split]").forEach((split) => {
		const verb = split.dataset.queryPolicySplit === "block" ? "Block" : "Allow";
		split.querySelectorAll(":scope > [data-split-action]").forEach((action) => {
		  const side = action.dataset.splitAction;
		  const offered = applies[split.dataset.queryPolicySplit][side] && (side === "everyone" || Boolean(ruleSet));
		  action.toggleAttribute("data-split-unavailable", !offered);
		  const ruleSetInput = action.querySelector("[data-query-detail-rule-set]");
		  if (ruleSetInput) ruleSetInput.value = ruleSet;
		  const label = action.querySelector("button span");
		  if (label) label.textContent = !ruleSet ? verb : `${verb} for ${side === "rule-set" ? ruleSet : "Everyone"}`;
		});
		const name = split.querySelector("[data-query-policy-rule-set-name]");
		if (name) name.textContent = ruleSet;
		setupSplitButton(split);
		split.sableSelectSplit();
	  });
	  const why = dialog.querySelector("[data-query-detail-why]");
	  if (why) {
		// A device in a rule set gets the answer for that device.
		const device = row.dataset.queryDetailCheckDevice;
		why.href = `/blocked/check/${encodeURIComponent(domain.replace(/\.$/, ""))}${device ? `?${new URLSearchParams({device})}` : ""}`;
		why.hidden = source !== "blocked" || !domain;
	  }
	  // The row fills the panel at once, and the address still changes to
	  // the query's own, so it can be shared or reopened.
	  const link = row.dataset.queryDetailLink || "";
	  const copyLink = dialog.querySelector("[data-query-detail-copy-link]");
	  if (copyLink) {
		copyLink.dataset.copyUrl = link;
		copyLink.hidden = !link;
	  }
	  if (link) {
		const target = new URL(link, window.location.origin);
		dialog.dataset.dialogUrl = target.pathname + target.search;
		dialog.dataset.drawerShown = target.pathname;
	  }
	  showRoutedDialog(dialog, Boolean(link), document.activeElement);
	};
	// A drawer that shows one record at a time, such as a device, has an
	// address for each record: its route followed by the record's ID.
	const drawerRecord = (dialog, path) => {
	  const route = dialog.dataset.drawerRoute;
	  if (!route || !path.startsWith(route)) return null;
	  const id = path.slice(route.length);
	  if (!id || id.includes("/")) return null;
	  try {
		return decodeURIComponent(id);
	  } catch (_) {
		return null;
	  }
	};
	// Opening a record's address loads the record into its drawer, starting
	// from the drawer's loading state.
	const loadDrawerRecord = (dialog, id) => {
	  const target = document.getElementById(dialog.dataset.drawerTarget || "");
	  if (!target || !dialog.dataset.drawerContent) return;
	  const loading = document.getElementById(dialog.dataset.drawerTemplate || "");
	  if (loading?.content) target.replaceChildren(loading.content.cloneNode(true));
	  const content = new URL(dialog.dataset.drawerContent, window.location.origin);
	  content.searchParams.set(dialog.dataset.drawerParam || "id", id);
	  // The range, and anything else the drawer names, carries over from the
	  // page's address.
	  const current = new URLSearchParams(window.location.search);
	  ["range", ...(dialog.dataset.drawerForward || "").split(",")].forEach((name) => {
		const value = name && current.get(name);
		if (value) content.searchParams.set(name, value);
	  });
	  htmx.ajax("GET", content.pathname + content.search, {target: `#${target.id}`, swap: "innerHTML"});
	};
	const syncRoutedDialogs = () => {
	  const path = window.location.pathname;
	  const dialogs = [...document.querySelectorAll("dialog[data-dialog-url], dialog[data-drawer-route]")];
	  dialogs.forEach(setupRoutedDialog);
	  let active = dialogs.find((dialog) => !dialog.dataset.drawerRoute && routedDialogPath(dialog.dataset.dialogUrl) === path) ||
		dialogs.find((dialog) => !dialog.dataset.drawerFallback && drawerRecord(dialog, path) !== null);
	  // A fallback, such as the drawer for a finding that is no longer on the
	  // page, waits for the content it would stand in for.
	  if (!active && !document.querySelector("[data-drawer-pending]")) {
		active = dialogs.find((dialog) => dialog.dataset.drawerFallback && drawerRecord(dialog, path) !== null);
	  }
	  // Drawers the active one was opened from stay open beneath it.
	  const kept = new Set();
	  for (let dialog = active; dialog && !kept.has(dialog); dialog = dialog.sableUnder) kept.add(dialog);
	  dialogs.forEach((dialog) => {
		if (!kept.has(dialog) && dialog.open && !dialog.sableUnrouted) dialog.close();
	  });
	  if (!active) return;
	  if (active.dataset.drawerRoute) {
		if (active.dataset.drawerShown !== path) loadDrawerRecord(active, drawerRecord(active, path));
		active.dataset.dialogUrl = path + window.location.search;
		active.dataset.drawerShown = path;
	  }
	  showRoutedDialog(active);
	};
	const openAutomaticDialogs = () => {
	  document.querySelectorAll('dialog[data-dialog-auto-open="true"]').forEach((dialog) => {
		if (!dialog.open) showRoutedDialog(dialog, false, null);
		dialog.removeAttribute("data-dialog-auto-open");
	  });
	};
	const setupCommandPalette = () => {
	  const palette = document.querySelector("[data-command-palette]");
	  if (!palette || palette.dataset.commandReady === "true") return;
	  palette.dataset.commandReady = "true";
	  let commandFeedback = document.querySelector("#command-feedback");
	  if (!commandFeedback) {
		commandFeedback = document.createElement("div");
		commandFeedback.id = "command-feedback";
		commandFeedback.setAttribute("aria-live", "polite");
		document.body.append(commandFeedback);
	  }
	  setupDialogAccessibility(palette);
	  const input = palette.querySelector("[data-command-input]");
	  const list = palette.querySelector("[data-command-list]");
	  const empty = palette.querySelector("[data-command-empty]");
	  const status = palette.querySelector("[data-command-status]");
	  const inputLabel = palette.querySelector("[data-command-input-label]");
	  const searchScope = palette.querySelector("[data-command-search-scope]");
	  const searchScopeLabel = palette.querySelector("[data-command-search-label]");
	  const searchModes = palette.querySelector("[data-command-search-modes]");
	  let searchModeButtons = [];
	  const defaultFooterItems = [...palette.querySelectorAll("[data-command-footer-default]")];
	  const searchFooterItems = [...palette.querySelectorAll("[data-command-footer-search]")];
	  const searchModeFooterItems = [...palette.querySelectorAll("[data-command-footer-search-mode]")];
	  const items = [...palette.querySelectorAll("[data-command-item]")];
	  const groups = [...palette.querySelectorAll("[data-command-group]")];
	  const pendingParameter = "sable-command";
	  const pendingSearchParameter = "sable-search";
	  const defaultInputPlaceholder = input.placeholder;
	  const itemOrder = new Map(items.map((item, index) => [item, index]));
	  const groupOrder = new Map(groups.map((group, index) => [group, index]));
	  let visibleItems = items;
	  let activeIndex = 0;
	  let searchCommand = null;
	  let searchParameter = "";
	  let commandQuery = "";

	  const normalize = (value) => (value || "").toLowerCase().trim().replace(/\s+/g, " ");
	  const fuzzyContains = (candidate, needle) => {
		if (candidate.includes(needle)) return true;
		let cursor = 0;
		for (const character of needle) {
		  cursor = candidate.indexOf(character, cursor);
		  if (cursor < 0) return false;
		  cursor++;
		}
		return true;
	  };
	  const commandLabelWords = (item) => normalize(item.dataset.commandLabel).split(/[^a-z0-9]+/).filter(Boolean);
	  const commandAcronym = (item) => commandLabelWords(item)
		.filter((word) => !["edit", "set", "up", "view", "the", "for"].includes(word))
		.map((word) => word[0]).join("");
	  const matchesQuery = (item, query) => {
		const normalizedQuery = normalize(query);
		if (!normalizedQuery) return true;
		const candidate = normalize(`${item.dataset.commandLabel} ${item.dataset.commandKeywords} ${item.textContent}`);
		const words = candidate.split(/[^a-z0-9]+/).filter(Boolean);
		if (!normalizedQuery.includes(" ") && commandAcronym(item).startsWith(normalizedQuery)) return true;
		return normalizedQuery.split(" ").filter(Boolean).every((token) => candidate.includes(token) || words.some((word) => fuzzyContains(word, token)));
	  };
	  const commandRank = (item, query) => {
		const normalizedQuery = normalize(query);
		if (!normalizedQuery) return itemOrder.get(item);
		const label = normalize(item.dataset.commandLabel);
		const keywords = normalize(item.dataset.commandKeywords);
		const labelWords = commandLabelWords(item);
		const keywordWords = keywords.split(/[^a-z0-9]+/).filter(Boolean);
		const labelAcronym = commandAcronym(item);
		if (label === normalizedQuery) return 0;
		if (labelAcronym === normalizedQuery) return 10;
		if (label.startsWith(normalizedQuery)) return 20;
		if (labelWords.includes(normalizedQuery)) return 40;
		if (label.includes(normalizedQuery)) return 60;
		if (keywordWords.includes(normalizedQuery)) return 100;
		if (keywords.includes(normalizedQuery)) return 200;
		const queryWords = normalizedQuery.split(" ").filter(Boolean);
		if (queryWords.every((token) => labelWords.some((word) => word.startsWith(token)))) return 300;
		if (queryWords.every((token) => labelWords.some((word) => fuzzyContains(word, token)))) return 400;
		return 500 + itemOrder.get(item);
	  };
	  const setActive = (index, scroll = false) => {
		items.forEach((item) => {
		  item.classList.remove("active");
		  item.setAttribute("aria-selected", "false");
		});
		if (visibleItems.length === 0) {
		  activeIndex = -1;
		  input.removeAttribute("aria-activedescendant");
		  return;
		}
		activeIndex = (index + visibleItems.length) % visibleItems.length;
		const active = visibleItems[activeIndex];
		active.classList.add("active");
		active.setAttribute("aria-selected", "true");
		input.setAttribute("aria-activedescendant", active.id);
		if (scroll) active.scrollIntoView({block: "nearest"});
	  };
	  const updateResults = () => {
		const query = input.value;
		items.forEach((item) => { item.hidden = !matchesQuery(item, query); });
		groups.forEach((group) => {
		  const groupItems = [...group.querySelectorAll("[data-command-item]")];
		  groupItems.sort((left, right) => Number(left.hidden) - Number(right.hidden) || commandRank(left, query) - commandRank(right, query));
		  group.append(...groupItems);
		});
		groups.sort((left, right) => {
		  const leftRank = Math.min(...[...left.querySelectorAll("[data-command-item]:not([hidden])")].map((item) => commandRank(item, query)), Number.POSITIVE_INFINITY);
		  const rightRank = Math.min(...[...right.querySelectorAll("[data-command-item]:not([hidden])")].map((item) => commandRank(item, query)), Number.POSITIVE_INFINITY);
		  return leftRank - rightRank || groupOrder.get(left) - groupOrder.get(right);
		});
		list.append(...groups);
		groups.forEach((group) => { group.hidden = !group.querySelector("[data-command-item]:not([hidden])"); });
		visibleItems = [...list.querySelectorAll("[data-command-item]:not([hidden])")];
		list.hidden = visibleItems.length === 0;
		empty.hidden = visibleItems.length !== 0;
		setActive(0);
		if (palette.open) status.textContent = `${visibleItems.length} ${visibleItems.length === 1 ? "command" : "commands"} available`;
	  };
	  const currentRoute = () => window.location.pathname + window.location.search;
	  const routeValue = (value) => {
		const target = new URL(value || window.location.href, window.location.origin);
		return target.pathname + target.search;
	  };
	  const visibleDialogTrigger = (dialog) => {
		const triggers = [...document.querySelectorAll(`[data-dialog-open="${CSS.escape(dialog.id)}"]`)];
		return triggers.find((candidate) => candidate.getClientRects().length > 0 && !candidate.closest("[hidden]")) ||
		  triggers.find((candidate) => !candidate.closest("[hidden]"));
	  };
	  const searchModesFor = (item) => {
		try {
		  const modes = JSON.parse(item?.dataset.commandSearchModesConfig || "[]");
		  return Array.isArray(modes) ? modes : [];
		} catch (_) {
		  return [];
		}
	  };
	  const localCommandTarget = (payload, returnFocus = null) => {
		if (payload.theme) {
		  applyTheme(payload.theme);
		  announce(`${payload.label} selected`);
		  return true;
		}
		if (payload.dialog) {
		  const dialog = document.getElementById(payload.dialog);
		  if (!dialog) return false;
		  showRoutedDialog(dialog, false, returnFocus || visibleDialogTrigger(dialog) || null);
		  announce(`${payload.label} opened`);
		  return true;
		}
		if (payload.focus) {
		  const target = document.querySelector(payload.focus);
		  if (!target) return false;
		  if (payload.valueTarget) {
			const valueTarget = document.querySelector(payload.valueTarget);
			if (!valueTarget) return false;
			valueTarget.value = payload.targetValue || "";
			valueTarget.dispatchEvent(new Event("input", {bubbles: true}));
			valueTarget.dispatchEvent(new Event("change", {bubbles: true}));
		  }
		  const dialog = target.closest("dialog");
		  if (dialog && !dialog.open) showRoutedDialog(dialog, false, returnFocus || visibleDialogTrigger(dialog) || null);
		  const disclosure = target.closest("details");
		  if (disclosure) disclosure.open = true;
		  if (Object.hasOwn(payload, "value")) {
			target.value = payload.value;
			target.dispatchEvent(new Event("input", {bubbles: true}));
		  }
		  target.focus();
		  target.select?.();
		  target.scrollIntoView({block: "center"});
		  if (payload.submit) {
			const form = document.querySelector(payload.submit);
			if (!form) return false;
			form.requestSubmit();
			announce(`${payload.label} started`);
		  } else {
			announce(`${payload.label} ready`);
		  }
		  return true;
		}
		return false;
	  };
	  const commandPayload = (item) => ({
		label: item.dataset.commandLabel,
		route: item.dataset.commandRoute,
		dialog: item.dataset.commandDialog,
		focus: item.dataset.commandFocus,
		theme: item.dataset.commandTheme,
		submit: item.dataset.commandSearchSubmit,
	  });
	  const configureSearchModes = (item, modes) => {
		searchModes.setAttribute("aria-label", item.dataset.commandSearchModesLabel || `${item.dataset.commandLabel} options`);
		searchModeButtons = modes.map((mode, index) => {
		  const button = document.createElement("button");
		  button.type = "button";
		  button.setAttribute("role", "radio");
		  button.setAttribute("aria-checked", String(index === 0));
		  button.tabIndex = index === 0 ? 0 : -1;
		  button.dataset.commandSearchMode = "";
		  button.dataset.commandSearchModeParam = mode.parameter || "";
		  button.dataset.commandSearchModePrompt = mode.prompt || "";
		  button.dataset.commandSearchModeInputLabel = mode.inputLabel || "";
		  button.dataset.commandSearchModeExtraParam = mode.extraParameter || "";
		  button.dataset.commandSearchModeExtraValue = mode.extraValue || "";
		  button.dataset.commandSearchModeValueTarget = mode.valueTarget || "";
		  button.textContent = mode.label;
		  return button;
		});
		searchModes.replaceChildren(...searchModeButtons);
	  };
	  const selectSearchMode = (button, focus = false) => {
		searchModeButtons.forEach((candidate) => {
		  const selected = candidate === button;
		  candidate.setAttribute("aria-checked", String(selected));
		  candidate.tabIndex = selected ? 0 : -1;
		});
		searchParameter = button.dataset.commandSearchModeParam || "";
		input.placeholder = button.dataset.commandSearchModePrompt || searchCommand?.dataset.commandSearchPrompt || "Search…";
		inputLabel.textContent = button.dataset.commandSearchModeInputLabel || `${searchCommand?.dataset.commandLabel || "Search"} by ${button.textContent}`;
		status.textContent = `${button.textContent} selected.`;
		if (focus) button.focus();
	  };
	  const restoreCommandMode = (query = "") => {
		searchCommand = null;
		searchParameter = "";
		searchScope.hidden = true;
		searchModes.hidden = true;
		searchModes.removeAttribute("aria-label");
		searchModes.replaceChildren();
		searchModeButtons = [];
		defaultFooterItems.forEach((item) => { item.hidden = false; });
		searchFooterItems.forEach((item) => { item.hidden = true; });
		searchModeFooterItems.forEach((item) => { item.hidden = true; });
		inputLabel.textContent = "Search commands";
		input.placeholder = defaultInputPlaceholder;
		input.setAttribute("role", "combobox");
		input.setAttribute("aria-autocomplete", "list");
		input.setAttribute("aria-controls", list.id);
		input.setAttribute("aria-expanded", String(palette.open));
		input.value = query;
		updateResults();
	  };
	  const beginSearch = (item) => {
		commandQuery = input.value;
		searchCommand = item;
		items.forEach((candidate) => {
		  candidate.classList.remove("active");
		  candidate.setAttribute("aria-selected", "false");
		});
		input.removeAttribute("aria-activedescendant");
		input.removeAttribute("aria-autocomplete");
		input.removeAttribute("aria-controls");
		input.removeAttribute("aria-expanded");
		input.setAttribute("role", "searchbox");
		input.value = "";
		searchScopeLabel.textContent = item.dataset.commandLabel;
		searchScope.hidden = false;
		const modeConfigurations = searchModesFor(item);
		if (modeConfigurations.length > 1) {
		  configureSearchModes(item, modeConfigurations);
		  searchModes.hidden = false;
		  searchModeFooterItems.forEach((footerItem) => { footerItem.hidden = false; });
		  selectSearchMode(searchModeButtons[0]);
		} else {
		  searchModes.hidden = true;
		  searchModeFooterItems.forEach((footerItem) => { footerItem.hidden = true; });
		  searchParameter = item.dataset.commandSearchParam || "";
		  inputLabel.textContent = item.dataset.commandLabel;
		  input.placeholder = item.dataset.commandSearchPrompt || `${item.dataset.commandLabel}…`;
		}
		list.hidden = true;
		empty.hidden = true;
		defaultFooterItems.forEach((footerItem) => { footerItem.hidden = true; });
		searchFooterItems.forEach((footerItem) => { footerItem.hidden = false; });
		status.textContent = `${item.dataset.commandLabel}. Type a search term and press Enter.`;
		input.focus();
	  };
	  const runSearch = (item) => {
		const query = input.value.trim();
		if (!query) {
		  status.textContent = "Enter a search term.";
		  return;
		}
		const target = new URL(item.dataset.commandRoute, window.location.origin);
		const parameter = searchParameter;
		if (parameter) target.searchParams.set(parameter, query);
		const selectedMode = searchModeButtons.find((button) => button.getAttribute("aria-checked") === "true");
		if (selectedMode?.dataset.commandSearchModeExtraParam) {
		  target.searchParams.set(selectedMode.dataset.commandSearchModeExtraParam, selectedMode.dataset.commandSearchModeExtraValue);
		}
		target.searchParams.set(pendingSearchParameter, query);
		target.searchParams.set(pendingParameter, item.id);
		palette.close();
		window.location.assign(target.href);
	  };
	  const runPostCommand = async (item) => {
		if (item.dataset.commandPending === "true") return;
		const label = item.dataset.commandLabel;
		const routeAfter = item.dataset.commandRouteAfter || "";
		let values = {};
		let headers = {};
		try { values = JSON.parse(item.dataset.commandValues || "{}"); } catch (_) {}
		try { headers = JSON.parse(document.body.getAttribute("hx-headers:inherited") || "{}"); } catch (_) {}
		item.dataset.commandPending = "true";
		item.setAttribute("aria-busy", "true");
		palette.close();
		announce(`${label} started`);
		const blockingTarget = item.dataset.commandPost.startsWith("/ui/blocking/") ? document.querySelector("#blocking-content") : null;
		const target = blockingTarget || commandFeedback;
		const targetSelector = blockingTarget ? undefined : ".toast-region";
		const targetName = target.id ? `#${CSS.escape(target.id)}` : "#command-feedback";
		let requestContext;
		const observeRequest = (event) => {
			const ctx = event.detail?.ctx;
			if (event.type === "htmx:before:request") {
				if (ctx?.sourceElement === item) requestContext = ctx;
				return;
			}
			if (event.type === "htmx:finally:request" && ctx === requestContext) requestContext = ctx;
		};
		document.addEventListener("htmx:before:request", observeRequest);
		document.addEventListener("htmx:finally:request", observeRequest);
		try {
		  if (!window.htmx?.ajax) throw new Error("HTMX is unavailable");
		  await window.htmx.ajax("POST", new URL(item.dataset.commandPost, window.location.origin).href, {
			source: item,
			target,
			select: targetSelector,
			swap: blockingTarget ? "outerHTML" : "innerHTML",
			values,
			headers: {...headers, "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8", "HX-Target": targetName},
		  });
		  const statusCode = requestContext?.response?.status;
		  const requestFailed = !requestContext || !Number.isInteger(statusCode) || statusCode < 200 || statusCode >= 300 || String(requestContext.status || "").startsWith("error:");
		  if (!requestFailed) {
			announce(`${label} completed`);
			if (routeAfter) window.location.assign(new URL(routeAfter, window.location.origin).href);
		  }
		  else announce(`${label} failed`);
		} catch (_) {
		  announce(`${label} failed`);
		} finally {
		  document.removeEventListener("htmx:before:request", observeRequest);
		  document.removeEventListener("htmx:finally:request", observeRequest);
		  item.removeAttribute("aria-busy");
		  delete item.dataset.commandPending;
		}
	  };
	  const execute = (item) => {
		if (!item) return;
		if (item.dataset.commandSearch === "true") {
		  beginSearch(item);
		  return;
		}
		if (item.dataset.commandPost) {
		  void runPostCommand(item);
		  return;
		}
		const href = item.dataset.commandHref;
		if (href) {
		  const target = new URL(href, window.location.origin);
		  palette.close();
		  if (target.pathname + target.search === currentRoute()) {
			announce(`${item.dataset.commandLabel} is already open`);
			return;
		  }
		  window.location.assign(target.href);
		  return;
		}
		const payload = commandPayload(item);
		if (payload.route && routeValue(payload.route) !== currentRoute()) {
		  const target = new URL(payload.route, window.location.origin);
		  target.searchParams.set(pendingParameter, item.id);
		  palette.close();
		  window.location.assign(target.href);
		  return;
		}
		const returnFocus = palette.sableReturnFocus;
		if (payload.dialog) palette.sableReturnFocus = null;
		palette.close();
		window.requestAnimationFrame(() => {
		  if (!localCommandTarget(payload, payload.dialog ? returnFocus : null)) announce(`${payload.label} is unavailable on this page`);
		});
	  };
	  const open = (trigger = null) => {
		if (palette.open) {
		  palette.close();
		  return;
		}
		palette.sableReturnFocus = trigger || (document.activeElement !== document.body ? document.activeElement : null);
		palette.showModal();
		document.querySelectorAll("[data-command-open]").forEach((button) => button.setAttribute("aria-expanded", "true"));
		restoreCommandMode();
		window.requestAnimationFrame(() => input.focus());
	  };

	  input.addEventListener("input", () => { if (!searchCommand) updateResults(); });
	  input.addEventListener("keydown", (event) => {
		if (event.isComposing) return;
		if (searchCommand && !searchModes.hidden && ["ArrowLeft", "ArrowRight"].includes(event.key)) {
		  event.preventDefault();
		  const current = Math.max(0, searchModeButtons.findIndex((button) => button.getAttribute("aria-checked") === "true"));
		  const direction = event.key === "ArrowRight" ? 1 : -1;
		  const next = (current + direction + searchModeButtons.length) % searchModeButtons.length;
		  selectSearchMode(searchModeButtons[next]);
		  return;
		}
		if (!searchCommand && ["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
		  event.preventDefault();
		  if (event.key === "Home") setActive(0, true);
		  else if (event.key === "End") setActive(visibleItems.length - 1, true);
		  else setActive(activeIndex + (event.key === "ArrowDown" ? 1 : -1), true);
		  return;
		}
		if (event.key === "Enter") {
		  event.preventDefault();
		  if (searchCommand) runSearch(searchCommand);
		  else execute(visibleItems[activeIndex]);
		  return;
		}
		if (event.key === "Escape") {
		  event.preventDefault();
		  if (searchCommand) {
			restoreCommandMode(commandQuery);
			input.focus();
		  } else palette.close();
		}
	  });
	  items.forEach((item) => {
		item.addEventListener("pointermove", () => {
		  const index = visibleItems.indexOf(item);
		  if (index >= 0 && index !== activeIndex) setActive(index);
		});
		item.addEventListener("click", () => execute(item));
	  });
	  document.querySelectorAll("[data-command-open]").forEach((button) => {
		button.setAttribute("aria-expanded", "false");
		button.addEventListener("click", () => open(button));
	  });
	  palette.querySelector("[data-command-close]")?.addEventListener("click", () => palette.close());
	  palette.querySelector("[data-command-search-back]")?.addEventListener("click", () => {
		restoreCommandMode(commandQuery);
		input.focus();
	  });
	  searchModes.addEventListener("click", (event) => {
		const button = event.target.closest("[data-command-search-mode]");
		if (button) selectSearchMode(button);
	  });
	  searchModes.addEventListener("keydown", (event) => {
		if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(event.key)) return;
		event.preventDefault();
		const current = Math.max(0, searchModeButtons.indexOf(event.target.closest("[data-command-search-mode]")));
		let next = current;
		if (event.key === "Home") next = 0;
		else if (event.key === "End") next = searchModeButtons.length - 1;
		else next = (current + (["ArrowRight", "ArrowDown"].includes(event.key) ? 1 : -1) + searchModeButtons.length) % searchModeButtons.length;
		selectSearchMode(searchModeButtons[next], true);
	  });
	  palette.addEventListener("pointerdown", (event) => { if (event.target === palette) palette.close(); });
	  palette.addEventListener("close", () => {
		document.querySelectorAll("[data-command-open]").forEach((button) => button.setAttribute("aria-expanded", "false"));
		if (searchCommand) restoreCommandMode();
		input.setAttribute("aria-expanded", "false");
		input.removeAttribute("aria-activedescendant");
	  });
	  document.addEventListener("keydown", (event) => {
		if (event.repeat || event.altKey || event.shiftKey || !(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== "k") return;
		event.preventDefault();
		open();
	  });
	  const macShortcut = /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘K" : "Ctrl K";
	  document.querySelectorAll("[data-command-shortcut]").forEach((shortcut) => { shortcut.textContent = macShortcut; });
	  updateResults();

	  const currentURL = new URL(window.location.href);
	  const pendingID = currentURL.searchParams.get(pendingParameter);
	  if (pendingID) {
		const pendingSearch = currentURL.searchParams.get(pendingSearchParameter);
		currentURL.searchParams.delete(pendingParameter);
		currentURL.searchParams.delete(pendingSearchParameter);
		window.history.replaceState(window.history.state, "", currentURL.pathname + currentURL.search + currentURL.hash);
		const pendingItem = items.find((item) => item.id === pendingID);
		const pending = pendingItem ? commandPayload(pendingItem) : null;
		const pendingModes = searchModesFor(pendingItem);
		const pendingMode = pendingModes.find((mode) => mode.extraParameter && currentURL.searchParams.get(mode.extraParameter) === mode.extraValue) ||
		  pendingModes.find((mode) => mode.parameter && currentURL.searchParams.has(mode.parameter)) || pendingModes[0];
		if (pending && pendingMode) {
		  pending.focus = pendingMode.focus || pending.focus;
		  pending.valueTarget = pendingMode.valueTarget || "";
		  pending.targetValue = pendingMode.extraValue || "";
		}
		if (pending && pendingSearch !== null) pending.value = pendingSearch;
		const pendingRouteMatches = () => {
		  if (!pending?.route) return false;
		  const route = new URL(pending.route, window.location.origin);
		  const current = new URL(window.location.href);
		  return route.pathname === current.pathname && [...route.searchParams].every(([name, value]) => current.searchParams.get(name) === value);
		};
		window.requestAnimationFrame(() => {
		  if (pendingRouteMatches() && localCommandTarget(pending)) return;
		  const unavailable = () => {
			document.getElementById("main-content")?.focus();
			announce(`${pending?.label || "Command"} is unavailable`);
		  };
		  if (!pendingRouteMatches()) {
			unavailable();
			return;
		  }
		  // Part of a page can load after the page itself, as Insights loads its
		  // analysis, so give the command's target a few seconds to arrive.
		  let timer = 0;
		  const retry = () => {
			if (!localCommandTarget(pending)) return;
			window.clearTimeout(timer);
			document.body.removeEventListener("htmx:after:swap", retry);
		  };
		  timer = window.setTimeout(() => {
			document.body.removeEventListener("htmx:after:swap", retry);
			unavailable();
		  }, 10000);
		  document.body.addEventListener("htmx:after:swap", retry);
		});
	  }
	};
	// A link to a Settings card, such as /settings?tab=alerts#watches, opens
	// the card's tab, scrolls to it, and outlines it for a moment. Each
	// address does this once, not again whenever the card redraws.
	let linkedCardShown = "";
	const showLinkedCard = () => {
	  const hash = window.location.hash;
	  if (!hash || hash === linkedCardShown) return;
	  let card = null;
	  try {
		card = document.getElementById(decodeURIComponent(hash.slice(1)));
	  } catch (_) {
		return;
	  }
	  if (!card?.matches("[data-settings-card]")) return;
	  linkedCardShown = hash;
	  const panel = card.closest("[data-isotope-panel]");
	  if (panel?.hidden) {
		panel.closest("[data-isotope-tabs]")?.querySelector(`[data-isotope-tab="${CSS.escape(panel.dataset.isotopePanel)}"]`)?.click();
	  }
	  const smooth = !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
	  card.scrollIntoView({block: "start", behavior: smooth ? "smooth" : "auto"});
	  card.classList.add("is-linked");
	  window.setTimeout(() => card.classList.remove("is-linked"), 2000);
	};
	window.addEventListener("hashchange", showLinkedCard);
	// A search for a drawer's record, such as the Blocking page's Check a
	// domain box or the box in that drawer, opens the record it names at that
	// record's address. The form's other fields, such as the device a domain
	// is checked for, go in the address's query. The first one opened from
	// the page adds to history and the rest replace it, so closing returns to
	// the page.
	document.body.addEventListener("submit", (event) => {
	  const form = event.target.closest?.("form[data-drawer-navigate]");
	  if (!form) return;
	  event.preventDefault();
	  const dialog = form.closest("dialog[data-drawer-route]") || document.getElementById(form.dataset.drawerDialog || "");
	  const fields = new FormData(form);
	  const value = String(fields.get(form.dataset.drawerNavigate) || "").trim();
	  if (!dialog || !value) return;
	  const query = new URLSearchParams();
	  fields.forEach((field, name) => {
		if (name !== form.dataset.drawerNavigate && typeof field === "string" && field.trim()) query.set(name, field.trim());
	  });
	  const path = dialog.dataset.drawerRoute + encodeURIComponent(value) + (query.size ? `?${query}` : "");
	  if (drawerRecord(dialog, window.location.pathname) !== null) {
		window.history.replaceState(window.history.state, "", path);
	  } else {
		window.history.pushState({sableDialog: dialog.id}, "", path);
	  }
	  // Checking the same record again loads it again.
	  delete dialog.dataset.drawerShown;
	  syncRoutedDialogs();
	});
	window.addEventListener("popstate", syncRoutedDialogs);
	// Back and Forward between a page and a drawer opened over it stay on the
	// page: the drawer opens or closes. htmx would otherwise reload the page
	// for the entry it recorded when the page loaded.
	document.addEventListener("htmx:before:history:restore", (event) => {
	  const path = new URL(event.detail?.path || window.location.href, window.location.origin).pathname;
	  const dialogs = [...document.querySelectorAll("dialog[data-dialog-url], dialog[data-drawer-route]")];
	  const routed = dialogs.some((dialog) =>
		[dialog.dataset.dialogUrl, dialog.dataset.dialogBaseUrl].some((address) => address && routedDialogPath(address) === path) ||
		drawerRecord(dialog, path) !== null);
	  if (routed) event.preventDefault();
	});
	// The dashboard rankings refresh themselves on a timer. Replacing that block
	// while an operator has a "View all" list open would close it out from under
	// them, so the poll is dropped for that cycle and the next one catches up.
	// The check lives here rather than in an hx-trigger filter because the
	// console's CSP has no unsafe-eval for htmx to compile one with.
	document.body.addEventListener("htmx:before:request", (event) => {
	  if (event.detail?.ctx?.sourceElement?.id !== "dashboard-insights") return;
	  if (document.querySelector("#dashboard-insights dialog[open]")) event.preventDefault();
	});
	// A drawer that loads one record at a time starts from its loading state
	// when another record is opened, rather than showing the last one dimmed
	// until the new one arrives.
	document.body.addEventListener("htmx:before:request", (event) => {
	  const ctx = event.detail?.ctx;
	  const loading = document.getElementById(ctx?.sourceElement?.dataset?.drawerLoading || "");
	  if (event.defaultPrevented || !loading?.content || !ctx.target) return;
	  ctx.target.replaceChildren(loading.content.cloneNode(true));
	});
	// A drawer form that saves as its choices change, such as a rule set's
	// Blocking switch, brings the drawer back where it was scrolled once the
	// new content has settled.
	document.body.addEventListener("htmx:before:request", (event) => {
	  const ctx = event.detail?.ctx;
	  if (!ctx?.sourceElement?.closest?.("[data-keep-scroll]") || !ctx.target) return;
	  ctx.target.sableKeepScroll = ctx.target.querySelector(".query-detail-body")?.scrollTop;
	});
	document.body.addEventListener("htmx:after:swap", (event) => {
	  const target = event.detail?.ctx?.target;
	  const top = target?.sableKeepScroll;
	  if (top === undefined) return;
	  delete target.sableKeepScroll;
	  const restore = () => {
		const body = target.querySelector(".query-detail-body");
		if (body) body.scrollTop = top;
	  };
	  restore();
	  window.requestAnimationFrame(restore);
	});
	document.body.addEventListener("htmx:after:swap", () => {
	  syncRoutedDialogs();
	  openAutomaticDialogs();
	  // A drawer that loads asking for something, such as the domain to
	  // check, puts the cursor where it is asked.
	  const field = document.querySelector("dialog[open] [data-drawer-focus]");
	  if (field && !field.value && document.activeElement !== field) field.focus();
	});
	syncRoutedDialogs();
	openAutomaticDialogs();
	setupCommandPalette();
	showLinkedCard();

	const legacyCopyText = (value) => {
	  const fallback = document.createElement("textarea");
	  fallback.value = value;
	  fallback.setAttribute("readonly", "");
	  fallback.style.position = "fixed";
	  fallback.style.inset = "0 auto auto -9999px";
	  document.body.append(fallback);
	  fallback.focus();
	  fallback.select();
	  const copied = document.execCommand("copy");
	  fallback.remove();
	  return copied;
	};
	const copyText = async (value) => {
	  if (navigator.clipboard?.writeText) {
		try {
		  await navigator.clipboard.writeText(value);
		  return;
		} catch (_) {
		  // Embedded browsers may expose the API while denying permission.
		}
	  }
	  if (!legacyCopyText(value)) throw new Error("Clipboard access is unavailable");
	};

	document.body.addEventListener("click", async (event) => {
	  const replicaDisabled = event.target.closest?.('[data-replica-primary-only="true"]');
	  if (replicaDisabled) {
		event.preventDefault();
		event.stopPropagation();
		return;
	  }
	  const queryRow = event.target.closest?.("[data-query-detail-row]");
	  const queryDetailButton = event.target.closest?.("[data-query-detail-button]");
	  const queryInteractive = event.target.closest?.("button, a, input, select, textarea, label, form");
	  if (queryRow && (queryDetailButton || (!queryInteractive && !window.getSelection()?.toString()))) {
		showQueryDetail(queryRow);
		return;
	  }
	  const recordRow = event.target.closest?.("[data-record-dialog-row]");
	  const recordInteractive = event.target.closest?.("button, a, input, select, textarea, label, form, summary, [contenteditable]");
	  const recordOpener = recordRow?.querySelector(".record-open-button[data-dialog-open]");
	  if (recordOpener && !recordInteractive && !window.getSelection()?.toString()) {
		const dialog = document.getElementById(recordOpener.dataset.dialogOpen);
		showRoutedDialog(dialog, Boolean(recordOpener.dataset.dialogUrl), recordOpener);
		return;
	  }
	  // A row whose record loads on demand opens through its own button, so a
	  // click anywhere in the row does exactly what the button does.
	  const openerRow = event.target.closest?.("[data-row-opener]");
	  const openerInteractive = event.target.closest?.("button, a, input, select, textarea, label, summary, [data-row-opener-skip]");
	  if (openerRow && !openerInteractive && !window.getSelection()?.toString()) {
		openerRow.querySelector("[data-dialog-open]")?.click();
		return;
	  }
	  const dialogRow = event.target.closest("[data-dialog-open]");
	  if (dialogRow && dialogRow.tagName === "TR") {
		const dialog = document.getElementById(dialogRow.dataset.dialogOpen);
		const opener = event.target.closest("button, a") || dialogRow.querySelector("button, a");
		showRoutedDialog(dialog, false, opener);
		return;
	  }
	  const localBackupRestore = event.target.closest("[data-local-backup-restore]");
	  if (localBackupRestore) {
		const dialog = document.getElementById("local-backup-restore-dialog");
		const form = dialog?.querySelector("[data-local-backup-restore-form]");
		form?.reset();
		const name = localBackupRestore.dataset.localBackupName || "";
		const input = dialog?.querySelector("[data-local-backup-restore-input]");
		const label = dialog?.querySelector("[data-local-backup-restore-name]");
		if (input) input.value = name;
		if (label) label.textContent = name;
		const scheduled = localBackupRestore.dataset.localBackupScheduled === "true";
		const passphrase = dialog?.querySelector("[data-local-backup-passphrase]");
		const passphraseNote = dialog?.querySelector("[data-local-backup-passphrase-note]");
		if (passphrase) {
		  passphrase.required = !scheduled;
		  passphrase.placeholder = scheduled ? "Use the stored scheduled passphrase" : "Enter this backup's passphrase";
		}
		if (passphraseNote) passphraseNote.textContent = scheduled
		  ? "Leave blank to use the current vaulted passphrase, or enter an older value after a rotation."
		  : "This manual archive's passphrase is required.";
		showRoutedDialog(dialog, false, localBackupRestore);
		return;
	  }
	  const runLocalBackup = event.target.closest("[data-run-local-backup]");
	  if (runLocalBackup) {
		runLocalBackup.closest(".backup-run-menu")?.removeAttribute("open");
		const dialog = document.getElementById("run-local-backup-dialog");
		dialog?.querySelector("form")?.reset();
		const submit = dialog?.querySelector("[data-passphrase-submit]");
		if (submit) submit.disabled = true;
		showRoutedDialog(dialog, false, runLocalBackup);
		return;
	  }
	  const uploadBackupRestore = event.target.closest("[data-upload-backup-restore]");
	  if (uploadBackupRestore) {
		const dialog = document.getElementById("upload-backup-restore-dialog");
		const form = dialog?.querySelector("[data-upload-backup-restore-form]");
		form?.reset();
		updateBackupFileSelection(form?.querySelector("[data-backup-archive-input]"), false);
		setBackupUpload(form, 0, false);
		showRoutedDialog(dialog, false, uploadBackupRestore);
		return;
	  }
	  // Turning Insights off asks first, so the switch stays on until the
	  // dialog's Turn Off says otherwise.
	  const insightsOff = event.target.closest("[data-insights-off]");
	  if (insightsOff) {
		event.preventDefault();
		showRoutedDialog(document.getElementById(insightsOff.dataset.insightsOff), false, insightsOff);
		return;
	  }
	  const dialogOpen = event.target.closest("[data-dialog-open]");
	  if (dialogOpen) {
		const dialog = document.getElementById(dialogOpen.dataset.dialogOpen);
		dialogOpen.closest(".zone-action-menu")?.removeAttribute("open");
		// A drawer opened from another stacks on top of it, so closing it goes
		// back. One already open underneath, such as the app drawer a device
		// drawer was opened from, comes back by closing the drawer on top, and
		// keeps where it returns focus to.
		const from = dialogOpen.closest("dialog[open]");
		const reopening = Boolean(dialog?.open && from && from !== dialog);
		if (reopening) {
		  from.sableStacking = true;
		  from.close();
		}
		if (dialog) dialog.sableUnder = !reopening && from && from !== dialog ? from : null;
		// A drawer that shows one record at a time takes the address of the
		// record it is opening; its content loads from the opener itself.
		if (dialog?.dataset.drawerRoute && dialogOpen.dataset.dialogUrl) {
		  const target = new URL(dialogOpen.dataset.dialogUrl, window.location.origin);
		  dialog.dataset.dialogUrl = target.pathname + target.search;
		  dialog.dataset.drawerShown = target.pathname;
		}
		showRoutedDialog(dialog, Boolean(dialogOpen.dataset.dialogUrl), reopening ? null : dialogOpen);
		dialog?.sableSelectDialogTab?.(dialogOpen.dataset.dialogTabTarget);
		return;
	  }
	  // A wizard's Next and Back move between the steps of its own dialog.
	  const dialogStep = event.target.closest("[data-dialog-step]");
	  if (dialogStep) {
		mcpGrantGuard(dialogStep, () => dialogStep.closest("[data-dialog-tabs]")?.sableSelectDialogTab?.(dialogStep.dataset.dialogStep, true));
		return;
	  }
	  const dialogSwitch = event.target.closest("[data-dialog-switch]");
	  if (dialogSwitch) {
		const current = dialogSwitch.closest("dialog");
		const dialog = document.getElementById(dialogSwitch.dataset.dialogSwitch);
		const returnFocus = current?.sableReturnFocus || dialogSwitch;
		if (current) current.sableReturnFocus = null;
		current?.close();
		showRoutedDialog(dialog, false, returnFocus);
		dialog?.sableSelectDialogTab?.(dialogSwitch.dataset.dialogTabTarget);
		return;
	  }

	  const dialogClose = event.target.closest("[data-dialog-close]");
	  if (dialogClose) {
		dialogClose.closest("dialog")?.close();
		return;
	  }

	  const recordType = event.target.closest("[data-record-type-choice]");
	  if (recordType) {
		selectRecordType(recordType.closest("form"), recordType.dataset.recordTypeChoice);
		return;
	  }

      const quickQuery = event.target.closest("[data-query-type]");
      if (quickQuery) {
        const select = document.querySelector("#record-type");
        if (select) select.value = quickQuery.dataset.queryType;
      }

      const copyButton = event.target.closest("[data-copy-target], [data-copy-url]");
      if (!copyButton) return;
      // A link is copied as a full address, so it opens from anywhere.
      const link = copyButton.dataset.copyUrl ? new URL(copyButton.dataset.copyUrl, window.location.origin).href : null;
      const target = link === null ? document.getElementById(copyButton.dataset.copyTarget) : null;
      if (link === null && !target) return;
	  const label = copyButton.querySelector("[data-copy-label]");
	  const previousLabel = label?.textContent;
	  const previousAriaLabel = copyButton.getAttribute("aria-label");
      try {
		const value = link ?? (target.textContent || "");
		await copyText(value);
		copyButton.classList.add("is-copied");
		copyButton.setAttribute("aria-label", "Copied to clipboard");
		copyButton.setAttribute("title", "Copied");
		announce("Copied to clipboard");
		if (label) label.textContent = "Copied";
		setTimeout(() => {
		  copyButton.classList.remove("is-copied");
		  if (previousAriaLabel === null) copyButton.removeAttribute("aria-label");
		  else copyButton.setAttribute("aria-label", previousAriaLabel);
		  copyButton.setAttribute("title", previousAriaLabel || "Copy to clipboard");
		  if (label) label.textContent = previousLabel;
		}, 2000);
      } catch (_) {
		copyButton.setAttribute("aria-label", "Copy failed");
		copyButton.setAttribute("title", "Copy failed — select the value and press Command-C");
		announce("Copy failed. Select the value and copy it manually.");
		if (label) label.textContent = "Copy failed";
      }
    });

	// An inline editor can ask Escape to press its Cancel button instead of
	// closing the dialog around it, so backing out of an edit keeps the drawer.
	document.addEventListener("keydown", (event) => {
	  if (event.key !== "Escape") return;
	  const field = event.target.closest?.("[data-escape-click]");
	  const cancel = field && document.querySelector(field.dataset.escapeClick);
	  if (!cancel) return;
	  event.preventDefault();
	  event.stopPropagation();
	  cancel.click();
	}, true);

	// Warn as soon as the two passphrase fields disagree. Finding out after the
	// archive has been built and sealed is a slow way to learn about a typo.
	const syncPassphrasePair = (form) => {
	  const first = form.querySelector("[data-passphrase]");
	  const second = form.querySelector("[data-passphrase-confirmation]");
	  const note = form.querySelector("[data-passphrase-note]");
	  const submit = form.querySelector("[data-passphrase-submit]");
	  if (!first || !second) return;
	  const typed = second.value.length > 0;
	  const matches = first.value === second.value;
	  const short = first.value.length > 0 && first.value.length < 12;
	  let message = "";
	  if (typed && !matches) message = "The passphrases do not match.";
	  else if (short) message = "Use at least 12 characters.";
	  if (note) {
		note.textContent = message;
		note.hidden = message === "";
	  }
	  second.setAttribute("aria-invalid", String(typed && !matches));
	  const optional = form.hasAttribute("data-passphrase-optional");
	  const bothBlank = first.value === "" && second.value === "";
	  if (submit) submit.disabled = message !== "" || (!optional && bothBlank) || (!bothBlank && (first.value === "" || second.value === ""));
	};
	// formatFileSize matches pages.FormatByteSize, so a file reads the same
	// size before upload as in the backup list after it.
	const formatFileSize = (bytes) => {
	  const unitSize = 1024;
	  const units = ["bytes", "KiB", "MiB", "GiB", "TiB"];
	  const unit = bytes > 0 ? Math.min(Math.floor(Math.log(bytes) / Math.log(unitSize)), units.length - 1) : 0;
	  const size = new Intl.NumberFormat(undefined, {maximumFractionDigits: unit === 0 ? 0 : 1}).format(bytes / unitSize ** unit);
	  return `${size} ${bytes === 1 ? "byte" : units[unit]}`;
	};
	const zoneFileContents = new WeakMap();
	const zoneDetectionRequests = new WeakMap();
	const detectZoneName = (contents) => {
	  const lines = contents.replace(/^\uFEFF/, "").split(/\r?\n/).map(line => line.split(";")[0]);
	  const origin = lines.map(line => line.match(/^\s*\$ORIGIN\s+(\S+)/i)).find(Boolean);
	  const soa = lines.map(line => line.match(/^(\S+)\s+(?:(?:IN|CH|HS|[0-9][0-9wdhms]*)\s+)*SOA\s/i)).find(Boolean);
	  const windows = contents.match(/^;\s*Database file \S+ for (\S+) zone\./mi);
	  const name = (origin?.[1] || (soa?.[1] !== "@" && soa?.[1]) || windows?.[1] || "").replace(/\.$/, "").toLowerCase();
	  return name.length <= 253 && name.split(".").every(label => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(label)) ? name : "";
	};
	const updateDetectedZoneName = async (form) => {
	  const name = form.querySelector("[data-zone-import-name]");
	  if (!name || name.dataset.manual === "true") return;
	  const request = {};
	  zoneDetectionRequests.set(form, request);
	  const fileInput = form.querySelector("[data-zone-file]");
	  const file = fileInput.disabled ? null : fileInput.files?.[0];
	  const help = form.querySelector("[data-zone-name-help]");
	  let contents = fileInput.disabled ? form.querySelector("[data-zone-import-text]").value : "";
	  let readFailed = false;
	  if (file) {
		name.value = "";
		help.textContent = "Detecting zone name…";
		if (!zoneFileContents.has(file)) zoneFileContents.set(file, file.text());
		try { contents = await zoneFileContents.get(file); } catch { readFailed = true; }
	  }
	  if (zoneDetectionRequests.get(form) !== request || name.dataset.manual === "true") return;
	  name.value = detectZoneName(contents);
	  help.textContent = name.value ? `Detected from ${file ? "file" : "contents"}. You can edit this name.` :
		readFailed ? "Couldn’t read the file to detect its zone name. Enter a zone name." :
		file || contents.trim() ? "No zone name detected. Enter a zone name to continue." :
		"Detected automatically from $ORIGIN or the SOA record.";
	};
	document.body.addEventListener("input", (event) => {
	  if (!event.target.matches("[data-zone-import-name]")) return;
	  event.target.dataset.manual = String(Boolean(event.target.value.trim()));
	  const form = event.target.closest("form");
	  if (event.target.value.trim()) form.querySelector("[data-zone-name-help]").textContent = "Your zone name will be used for this import.";
	  else updateDetectedZoneName(form);
	});
	const updateZoneImport = (form) => {
	  updateDetectedZoneName(form);
	  const fileInput = form.querySelector("[data-zone-file]");
	  const textarea = form.querySelector("[data-zone-import-text]");
	  const file = fileInput.files?.[0];
	  form.querySelector("[data-zone-import-submit]").disabled = fileInput.disabled ? !textarea.value.trim() : !file?.size;
	  void setFileDropzoneState(fileInput, Boolean(file));
	  form.querySelector("[data-zone-file-name]").textContent = file?.name || "";
	  form.querySelector("[data-zone-file-size]").textContent = file ? `${formatFileSize(file.size)} · ${file.size ? "Ready to import" : "File is empty"}` : "";
	};
	document.body.addEventListener("click", async (event) => {
	  const source = event.target.closest("[data-zone-import-source]");
	  if (!source) return;
	  const form = source.closest("form");
	  const textarea = source.querySelector("[data-zone-import-text]");
	  const fileInput = source.querySelector("[data-zone-file]");
	  const status = source.querySelector("[data-zone-import-status]");
	  const mode = event.target.closest("[data-zone-import-mode]");
	  if (mode) {
		const selected = mode.dataset.zoneImportMode;
		source.querySelectorAll("[data-zone-import-mode]").forEach(button => button.setAttribute("aria-pressed", String(button === mode)));
		source.querySelectorAll("[data-zone-import-panel]").forEach(panel => { panel.hidden = panel.dataset.zoneImportPanel !== selected; });
		fileInput.disabled = selected !== "file";
		textarea.disabled = selected !== "text";
		status.textContent = "";
		updateZoneImport(form);
		if (selected === "text") textarea.focus();
	  }
	  if (event.target.closest("[data-zone-file-remove]")) {
		fileInput.value = "";
		updateZoneImport(form);
		fileInput.focus();
	  }
	  const paste = event.target.closest("[data-zone-clipboard]");
	  if (paste) {
		const pasteShortcut = /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘V" : "Ctrl+V";
		const showKeyboardPaste = () => {
		  paste.dataset.keyboardPaste = "true";
		  paste.textContent = `Paste with ${pasteShortcut}`;
		  status.textContent = `Press ${pasteShortcut} to paste into the text box below.`;
		  textarea.focus();
		};
		if (paste.dataset.keyboardPaste === "true") {
		  showKeyboardPaste();
		  return;
		}
		paste.disabled = true;
		try {
		  const contents = await navigator.clipboard.readText();
		  if (contents) textarea.value = contents;
		  status.textContent = contents ? "Clipboard contents pasted. Review before importing." : "Your clipboard is empty. Paste or type contents below.";
		  updateZoneImport(form);
		} catch {
		  showKeyboardPaste();
		} finally {
		  paste.disabled = false;
		  if (!textarea.disabled) textarea.focus();
		}
	  }
	});
	["dragenter", "dragover", "dragleave", "drop"].forEach(type => document.body.addEventListener(type, (event) => {
	  const dropzone = event.target.closest("[data-file-dropzone]");
	  if (!dropzone) return;
	  event.preventDefault();
	  if (type === "dragleave" && event.relatedTarget && dropzone.contains(event.relatedTarget)) return;
	  dropzone.classList.toggle("is-dragging", type === "dragenter" || type === "dragover");
	  if (type !== "drop") return;
	  const files = event.dataTransfer?.files;
	  if (files?.length !== 1) {
		const status = dropzone.parentElement?.querySelector("[data-file-dropzone-status]");
		if (status) status.textContent = "Choose one file at a time.";
		return;
	  }
	  const input = dropzone.querySelector("[data-file-dropzone-input]");
	  input.files = files;
	  input.dispatchEvent(new Event("change", {bubbles: true}));
	}));

	document.body.addEventListener("input", (event) => {
	  const form = event.target.closest?.("[data-passphrase-pair]");
	  if (form) syncPassphrasePair(form);
	});
	document.body.addEventListener("htmx:after:request", (event) => {
	  const ctx = event.detail?.ctx;
	  const policy = ctx?.sourceElement?.closest?.("[data-query-detail-policy]");
	  if (policy && ctx.response?.status < 400) policy.closest("dialog")?.close();
	  const localRestore = ctx?.sourceElement?.closest?.("[data-local-backup-restore-form]");
	  if (localRestore && ctx.response?.status < 400) localRestore.closest("dialog")?.close();
	  const localRun = ctx?.sourceElement?.closest?.("[data-local-backup-run-form]");
	  if (localRun && ctx.response?.status < 400) localRun.closest("dialog")?.close();
	  const uploadedRestore = ctx?.sourceElement?.closest?.("[data-upload-backup-restore-form]");
	  if (uploadedRestore && ctx.response?.status < 400) uploadedRestore.closest("dialog")?.close();
	  const insightsForm = ctx?.sourceElement?.closest?.("[data-insights-form]");
	  if (insightsForm && ctx.response?.status < 400) insightsForm.closest("dialog")?.close();
	});

	// Read the unencrypted envelope header so a file identifies itself before
	// anyone commits to replacing a deployment with it.
	const BACKUP_MAGIC = "SABLEBAK";
	const describeArchive = async (file) => {
	  const head = new Uint8Array(await file.slice(0, 65536).arrayBuffer());
	  if (head.length < 13) throw new Error("too short");
	  if (new TextDecoder().decode(head.slice(0, 8)) !== BACKUP_MAGIC) throw new Error("not a backup");
	  const headerLength = new DataView(head.buffer).getUint32(9, false);
	  if (!headerLength || headerLength > head.length - 13) throw new Error("unreadable header");
	  const header = JSON.parse(new TextDecoder().decode(head.slice(13, 13 + headerLength)));
	  return header.summary || {};
	};
	const showArchivePreview = async (input) => {
	  const preview = input.closest("form")?.querySelector("[data-backup-archive-preview]");
	  if (!preview) return;
	  const title = preview.querySelector("[data-backup-archive-title]");
	  const detail = preview.querySelector("[data-backup-archive-detail]");
	  const file = input.files?.[0];
	  const selection = preview.closest(".file-dropzone-selection");
	  if (!file) {
		preview.hidden = true;
		selection?.classList.remove("is-invalid");
		return;
	  }
	  const inline = preview.classList.contains("inline");
	  const titleWithSize = (value) => inline ? `${formatFileSize(file.size)} · ${value}` : value;
	  preview.hidden = false;
	  preview.classList.remove("is-invalid");
	  selection?.classList.remove("is-invalid");
	  if (title) title.textContent = titleWithSize("Reading archive…");
	  if (detail) detail.textContent = "";
	  try {
		const summary = await describeArchive(file);
		if (input.files?.[0] !== file) return;
		const host = summary.hostname || "an unnamed host";
		const taken = summary.created_at ? new Date(summary.created_at) : null;
		const when = taken && !Number.isNaN(taken.valueOf())
		  ? taken.toLocaleString(undefined, {dateStyle: "medium", timeStyle: "short"})
		  : "an unknown date";
		if (title) title.textContent = titleWithSize(`Backup from ${host}`);
		if (detail) {
		  detail.textContent = summary.sable_version
			? `Taken ${when} · Sable ${summary.sable_version}`
			: `Taken ${when}`;
		}
	  } catch {
		if (input.files?.[0] !== file) return;
		preview.classList.add("is-invalid");
		selection?.classList.add("is-invalid");
		if (title) title.textContent = titleWithSize("Not a Sable backup");
		if (detail) detail.textContent = "Choose a .sablebackup archive.";
	  }
	};
	const setFileDropzoneState = async (input, hasFile, animate = true) => {
	  const root = input?.closest("[data-file-dropzone-root]");
	  const dropzone = root?.querySelector("[data-file-dropzone]");
	  const selection = root?.querySelector(".file-dropzone-selection");
	  if (!root || !dropzone || !selection) return;
	  const state = hasFile ? "selected" : "empty";
	  const show = hasFile ? selection : dropzone;
	  const hide = hasFile ? dropzone : selection;
	  root.getAnimations().forEach((animation) => animation.cancel());
	  dropzone.getAnimations().forEach((animation) => animation.cancel());
	  selection.getAnimations().forEach((animation) => animation.cancel());
	  const transition = String(Number(root.dataset.fileDropzoneTransition || 0) + 1);
	  root.dataset.fileDropzoneTransition = transition;
	  root.dataset.fileDropzoneState = state;
	  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
	  if (!animate || reducedMotion || hide.hidden) {
		hide.hidden = true;
		show.hidden = false;
		root.style.removeProperty("overflow");
		return;
	  }
	  try {
		await hide.animate([
		  {opacity: 1, transform: "translateY(0) scale(1)"},
		  {opacity: 0, transform: "translateY(-.3rem) scale(.985)"},
		], {duration: 120, easing: "ease-in", fill: "forwards"}).finished;
	  } catch (_) {
		return;
	  }
	  if (root.dataset.fileDropzoneTransition !== transition) return;
	  const startHeight = root.getBoundingClientRect().height;
	  hide.hidden = true;
	  show.hidden = false;
	  const endHeight = root.getBoundingClientRect().height;
	  root.style.overflow = "hidden";
	  try {
		await Promise.all([
		  root.animate([{height: `${startHeight}px`}, {height: `${endHeight}px`}], {duration: 180, easing: "ease-out"}).finished,
		  show.animate([
			{opacity: 0, transform: "translateY(.3rem) scale(.985)"},
			{opacity: 1, transform: "translateY(0) scale(1)"},
		  ], {duration: 180, easing: "ease-out"}).finished,
		]);
	  } catch (_) {
		return;
	  } finally {
		if (root.dataset.fileDropzoneTransition === transition) root.style.removeProperty("overflow");
	  }
	};
	const updateBackupFileSelection = (input, animate = true) => {
	  if (!input) return;
	  const upload = input.closest("[data-backup-file-upload]");
	  const file = input.files?.[0];
	  const name = upload?.querySelector("[data-file-picker-name]");
	  const status = upload?.querySelector("[data-file-dropzone-status]");
	  void setFileDropzoneState(input, Boolean(file), animate);
	  if (name) name.textContent = file?.name || "";
	  if (status) status.textContent = "";
	  if (!file) {
		const preview = input.closest("form")?.querySelector("[data-backup-archive-preview]");
		if (preview) preview.hidden = true;
	  }
	};

	// Keep the staged download's countdown honest; the panel renders once and
	// would otherwise keep claiming whatever was true at render time.
	const tickBackupExpiry = () => {
	  document.querySelectorAll("[data-backup-expiry]").forEach((element) => {
		const deadline = Number(element.dataset.expiresAt);
		if (!deadline) return;
		const remaining = deadline - Date.now();
		if (remaining <= 0) {
		  element.textContent = "expired";
		  element.closest(".backup-download")?.setAttribute("hidden", "");
		  return;
		}
		const minutes = Math.round(remaining / 60000);
		element.textContent = minutes <= 1
		  ? "expires in under a minute, or when Sable restarts"
		  : `expires in ${minutes} minutes, or when Sable restarts`;
	  });
	};
	window.setInterval(tickBackupExpiry, 10000);
	document.body.addEventListener("htmx:after:swap", tickBackupExpiry);
	tickBackupExpiry();

	// Count down a hold to its end, in the words timeLeft uses on the server,
	// then load the panel again so it shows the device's blocking as it is.
	const timeLeft = (milliseconds) => {
	  let minutes = Math.round(milliseconds / 60000);
	  if (minutes < 1) return "under a minute left";
	  const parts = [];
	  for (const [size, one, many] of [[1440, "day", "days"], [60, "hour", "hours"], [1, "minute", "minutes"]]) {
		const count = Math.floor(minutes / size);
		minutes -= count * size;
		if (count > 0 && parts.length < 2) parts.push(`${count} ${count === 1 ? one : many}`);
	  }
	  return `${parts.join(" ")} left`;
	};
	const tickCountdowns = () => {
	  document.querySelectorAll("[data-countdown-until]").forEach((element) => {
		const remaining = Number(element.dataset.countdownUntil) - Date.now();
		if (remaining > 0) {
		  element.textContent = timeLeft(remaining);
		  return;
		}
		element.textContent = "ending now";
		const {countdownRefresh: refresh, countdownTarget: target} = element.dataset;
		if (!refresh || element.dataset.countdownEnded) return;
		element.dataset.countdownEnded = "true";
		htmx.ajax("GET", refresh, {target, swap: "innerHTML"});
	  });
	};
	window.setInterval(tickCountdowns, 10000);
	document.body.addEventListener("htmx:after:swap", tickCountdowns);
	tickCountdowns();

	// Fetch does not expose upload progress. Backup restores therefore provide a
	// fetch-compatible XHR transport to htmx for this one request so large files
	// retain their real transfer meter without changing the rest of htmx 4.
	const backupUploadMeter = (form) => form?.querySelector("[data-backup-upload]");
	const setBackupUpload = (form, percent, visible) => {
	  const meter = backupUploadMeter(form);
	  if (!meter) return;
	  meter.hidden = !visible;
	  const fill = meter.querySelector("[data-backup-upload-fill]");
	  const label = meter.querySelector("[data-backup-upload-percent]");
	  if (fill) fill.style.width = `${percent}%`;
	  if (label) label.textContent = `${percent}%`;
	};
	const uploadProgressFetch = (form) => (input, init = {}) => new Promise((resolve, reject) => {
	  const xhr = new XMLHttpRequest();
	  const signal = init.signal;
	  const cleanup = () => signal?.removeEventListener("abort", abort);
	  const fail = (error) => { cleanup(); reject(error); };
	  const abort = () => xhr.abort();

	  xhr.open(init.method || "GET", input, true);
	  new Headers(init.headers).forEach((value, name) => xhr.setRequestHeader(name, value));
	  xhr.withCredentials = init.credentials === "include";
	  xhr.upload.addEventListener("progress", (event) => {
		if (!event.lengthComputable || !event.total) return;
		setBackupUpload(form, Math.round((event.loaded / event.total) * 100), true);
	  });
	  xhr.addEventListener("load", () => {
		const headers = new Headers();
		xhr.getAllResponseHeaders().trim().split(/[\r\n]+/).forEach((line) => {
		  const separator = line.indexOf(":");
		  if (separator > 0) headers.append(line.slice(0, separator).trim(), line.slice(separator + 1).trim());
		});
		cleanup();
		const body = [101, 204, 205, 304].includes(xhr.status) ? null : xhr.responseText;
		resolve(new Response(body, {status: xhr.status, statusText: xhr.statusText, headers}));
	  });
	  xhr.addEventListener("error", () => fail(new TypeError("Backup upload failed")));
	  xhr.addEventListener("abort", () => fail(new DOMException("Backup upload aborted", "AbortError")));
	  if (signal?.aborted) { fail(new DOMException("Backup upload aborted", "AbortError")); return; }
	  signal?.addEventListener("abort", abort, {once: true});
	  setBackupUpload(form, 0, true);
	  xhr.send(init.body);
	});
	document.body.addEventListener("htmx:before:request", (event) => {
	  const ctx = event.detail?.ctx;
	  const form = ctx?.sourceElement?.closest?.("[data-backup-restore-form]");
	  if (form) ctx.fetch = uploadProgressFetch(form);
	});
	document.body.addEventListener("htmx:finally:request", (event) => {
	  const form = event.detail?.ctx?.sourceElement?.closest?.("[data-backup-restore-form]");
	  if (form) setBackupUpload(form, 100, false);
	});

	// Keep the live chart refresh from replacing an open custom-range picker.
	document.body.addEventListener("htmx:config:request", (event) => {
	  const ctx = event.detail?.ctx;
	  const source = ctx?.sourceElement;
	  if (!source?.closest?.("#query-statistics")) return;
	  ctx.request.body.set("stats_scope", document.querySelector("#runtime-stats")?.dataset.statsScope || OVERVIEW_SCOPE_ALL);
	});
	document.body.addEventListener("htmx:before:request", (event) => {
	  const source = event.detail?.ctx?.sourceElement;
	  if (source?.id === "query-statistics" && source.querySelector("[data-range-popover]:not([hidden])")) {
		event.preventDefault();
		return;
	  }
	  if (source?.id === "cluster-live-status" && document.querySelector("dialog.confirmation-dialog[open]")) {
		event.preventDefault();
	  }
	});
	document.body.addEventListener("submit", (event) => {
	  if (!event.target.closest?.('[data-replica-read-only-form="true"]')) return;
	  event.preventDefault();
	  event.stopImmediatePropagation();
	}, true);

	document.body.addEventListener("htmx:confirm", (event) => {
	  const question = event.detail?.ctx?.confirm;
	  if (!question) return;
	  event.preventDefault();
	  const source = event.detail.ctx.sourceElement;
	  const confirmation = source?.closest?.("[data-confirm-title]") || source;
	  confirmAction(question, {
		title: confirmation?.dataset.confirmTitle,
		action: confirmation?.dataset.confirmAction,
		tone: confirmation?.dataset.confirmTone,
	  }).then((accepted) => accepted ? event.detail.issueRequest() : event.detail.dropRequest());
	});

	document.body.addEventListener("input", (event) => {
	  if (event.target.matches("[data-top-stats-search]")) {
		updateTopStatsDialog(event.target.closest("[data-top-stats-dialog]"));
		return;
	  }
	  if (event.target.matches("[data-list-search]")) {
		applyListFilter(event.target.closest("[data-list-filter-root]"), true);
		return;
	  }
	  if (event.target.matches("[data-zone-import-text]")) {
		event.target.closest("form").querySelector("[data-zone-import-status]").textContent = "";
		updateZoneImport(event.target.closest("form"));
		return;
	  }

	  if (event.target.matches("[data-zone-search]")) {
		const root = event.target.closest("[data-zone-root]");
		const query = event.target.value.trim().toLowerCase();
		const type = root.querySelector("[data-zone-type-filter]")?.value || "all";
		const status = root.querySelector("[data-zone-status-filter]")?.value || "all";
		const rows = [...root.querySelectorAll("[data-zone-row]")];
		let visible = 0;
		rows.forEach((row) => {
		  const matches = row.dataset.zoneName.includes(query) && (type === "all" || row.dataset.zoneType === type) && (status === "all" || row.dataset.zoneStatus === status);
		  row.hidden = !matches;
		  if (matches) visible++;
		});
		const empty = root.querySelector("[data-zone-filter-empty]");
		if (empty) empty.hidden = visible !== 0 || rows.length === 0;
		announce(`${visible} zones shown`);
		return;
	  }

	  if (event.target.matches("[data-record-search]")) {
		const root = event.target.closest("[data-zone-root]");
		const query = event.target.value.trim().toLowerCase();
		const type = root.querySelector("[data-record-type-filter]")?.value || "all";
		const rows = [...root.querySelectorAll("[data-record-row]")];
		let visible = 0;
		rows.forEach((row) => {
		  const matches = row.dataset.recordName.includes(query) && (type === "all" || row.dataset.recordType === type);
		  row.hidden = !matches;
		  if (matches) visible++;
		});
		const empty = root.querySelector("[data-record-filter-empty]");
		if (empty) empty.hidden = visible !== 0 || rows.length === 0;
		announce(`${visible} records shown`);
		return;
	  }

	  if (event.target.matches("[data-domain-search]")) {
		const root = event.target.closest("[data-blocking-root]");
		const kind = event.target.dataset.domainSearch;
		const query = event.target.value.trim().toLowerCase();
		const rows = [...root.querySelectorAll(`[data-policy-domain][data-domain-kind="${kind}"]`)];
		let visible = 0;
		rows.forEach((row) => {
		  const matches = row.dataset.policyDomain.toLowerCase().includes(query);
		  row.hidden = !matches;
		  if (matches) visible++;
		});
		const empty = root.querySelector(`[data-domain-empty="${kind}"]`);
		if (empty) empty.hidden = visible !== 0 || rows.length === 0;
		const shown = root.querySelector(`[data-domain-shown="${kind}"]`);
		if (shown) {
		  shown.hidden = !query || visible === rows.length;
		  shown.textContent = `(${visible} shown)`;
		}
		announce(`${visible} ${kind === "allowed" ? "allowed" : "blocked"} domains shown`);
		return;
	  }

	  if (event.target.matches("[data-blocking-search]")) {
		const root = event.target.closest("[data-blocking-root]");
		const query = event.target.value.trim().toLowerCase();
		const rows = [...root.querySelectorAll("[data-blocked-domain]")];
		let visible = 0;
		rows.forEach((row) => {
		  const matches = row.dataset.blockedDomain.toLowerCase().includes(query);
		  row.hidden = !matches;
		  if (matches) visible++;
		});
		const empty = root.querySelector("[data-blocking-filter-empty]");
		if (empty) empty.hidden = visible !== 0 || rows.length === 0;
		announce(`${visible} blocking entries shown`);
		return;
	  }

	  if (!event.target.matches("[data-cache-search]")) return;
	  const dialog = event.target.closest("dialog");
	  const query = event.target.value.trim().toLowerCase();
	  const rows = [...dialog.querySelectorAll("[data-cache-domain]")];
	  let visible = 0;
	  rows.forEach((row) => {
		const matches = row.dataset.cacheDomain.toLowerCase().includes(query);
		row.hidden = !matches;
		if (matches) visible++;
	  });
	  const empty = dialog.querySelector("[data-cache-empty]");
	  if (empty) empty.hidden = visible !== 0 || rows.length === 0;
	  announce(`${visible} cached domains shown`);
	});

	document.body.addEventListener("change", (event) => {
	  if (event.target.matches("[data-time-format-preference]")) {
		const value = event.target.value === "24" ? "24" : "12";
		document.cookie = `sable_time_format=${value}; Path=/; Max-Age=31536000; SameSite=Lax`;
		window.location.reload();
		return;
	  }
	  if (event.target.matches("[data-record-name-preference]")) {
		const value = event.target.value === "full" ? "true" : "false";
		document.cookie = `sable_full_record_names=${value}; Path=/; Max-Age=31536000; SameSite=Lax`;
		window.location.reload();
		return;
	  }
	  if (event.target.matches("[data-top-stats-limit]")) {
		updateTopStatsDialog(event.target.closest("[data-top-stats-dialog]"));
		return;
	  }
	  if (event.target.matches("[data-dnssec-denial]")) {
		syncDNSSECDenial(event.target);
		return;
	  }
	  if (event.target.matches("[data-zone-create-type]")) {
		syncZoneCreateType(event.target.closest("[data-zone-create-form]"));
		return;
	  }
	  if (event.target.matches("[data-record-more-types]")) {
		selectRecordType(event.target.closest("form"), event.target.value);
		return;
	  }
	  if (event.target.matches("[data-backup-archive-input]")) {
		updateBackupFileSelection(event.target);
		showArchivePreview(event.target);
	  }
	  if (event.target.matches("[data-file-picker-input]")) {
		// A generic picker that only reports the chosen name. Binary uploads
		// such as backups must never be read into a textarea the way a zone
		// file is.
		const chosen = event.target.files?.[0];
		const label = event.target.closest("form")?.querySelector("[data-file-picker-name]");
		if (label) label.textContent = chosen?.name || "No file selected";
		return;
	  }
	  if (event.target.matches("[data-zone-file]")) {
		const form = event.target.closest("form");
		form.querySelector("[data-zone-import-status]").textContent = "";
		updateZoneImport(form);
		return;
	  }
	  if (event.target.matches("[data-zone-type-filter], [data-zone-status-filter]")) {
		event.target.closest("[data-zone-root]")?.querySelector("[data-zone-search]")?.dispatchEvent(new Event("input", {bubbles: true}));
		return;
	  }
	  if (event.target.matches("[data-record-type-filter]")) {
		event.target.closest("[data-zone-root]")?.querySelector("[data-record-search]")?.dispatchEvent(new Event("input", {bubbles: true}));
		return;
	  }
	  if (event.target.matches("[data-list-select]")) {
		applyListFilter(event.target.closest("[data-list-filter-root]"), true);
		return;
	  }
	  if (event.target.matches("[data-domain-import]") && event.target.files?.length) {
		event.target.form?.requestSubmit();
	  }
	});

	document.body.addEventListener("click", (event) => {
	  const removeBackup = event.target.closest("[data-backup-file-remove]");
	  if (removeBackup) {
		const upload = removeBackup.closest("[data-backup-file-upload]");
		const input = upload?.querySelector("[data-backup-archive-input]");
		if (input) {
		  input.value = "";
		  input.dispatchEvent(new Event("change", {bubbles: true}));
		  input.focus();
		}
		return;
	  }
	  const clearList = event.target.closest("[data-list-filter-clear]");
	  if (clearList) {
		const root = clearList.closest("[data-list-filter-root]");
		root?.querySelectorAll("[data-list-select]").forEach((select) => {
		  select.value = "";
		  select.sableSyncStyledSelect?.();
		});
		const search = root?.querySelector("[data-list-search]");
		if (search) {
		  search.value = "";
		  syncSearchClear(search);
		  search.focus();
		}
		applyListFilter(root, true);
		return;
	  }
	  const action = event.target.closest(".zone-import-menu button, .insight-hide-menu button");
	  if (action && !action.disabled) action.closest("details").removeAttribute("open");
	});

	const openMenus = "[data-menu][open]";
	document.addEventListener("pointerdown", (event) => {
	  document.querySelectorAll(openMenus).forEach((menu) => {
		if (!menu.contains(event.target)) menu.removeAttribute("open");
	  });
	});
	document.addEventListener("keydown", (event) => {
	  if (event.key !== "Escape") return;
	  const menus = document.querySelectorAll(openMenus);
	  // Escape closes only the menu, so a menu in a drawer keeps the drawer.
	  if (menus.length > 0) event.preventDefault();
	  menus.forEach((menu) => {
		menu.removeAttribute("open");
		menu.querySelector("summary")?.focus();
	  });
	});
	// A finding's hide menu opens upward when the drawer has no room below it.
	// It is opened here, not by the browser, so it is placed before it is drawn.
	document.addEventListener("click", (event) => {
	  const summary = event.target.closest?.(".insight-hide-menu > summary");
	  if (!summary || event.defaultPrevented) return;
	  event.preventDefault();
	  const menu = summary.parentElement;
	  menu.open = !menu.open;
	  if (menu.open) positionAnchoredPopover(menu, summary, menu.querySelector(":scope > form"));
	});

	document.body.addEventListener("change", (event) => {
	  if (!event.target.matches('input[name="response_type"], input[name="blocking_response_type"]')) return;
	  const form = event.target.closest("form");
	  const custom = form?.querySelector("[data-custom-addresses]");
	  if (custom) custom.hidden = event.target.value !== "custom";
	});

	// Single sign-on presets only fill in the fields that genuinely differ
	// between providers. Everything else is per-deployment, so a preset never
	// overwrites an issuer, a client id, or a redirect URL the operator typed.
	const ssoPresets = {
	  "pocket-id": { scopes: "openid profile email groups", groups_claim: "groups", username_claim: "preferred_username" },
	  "authentik": { scopes: "openid profile email", groups_claim: "groups", username_claim: "preferred_username" },
	  "keycloak": { scopes: "openid profile email roles", groups_claim: "groups", username_claim: "preferred_username" },
	  "entra": { scopes: "openid profile email", groups_claim: "groups", username_claim: "preferred_username" },
	  "google": { scopes: "openid profile email", groups_claim: "groups", username_claim: "email" },
	  "generic": { scopes: "openid profile email groups", groups_claim: "groups", username_claim: "preferred_username" },
	};
	document.body.addEventListener("click", (event) => {
	  const trigger = event.target.closest("[data-sso-preset]");
	  if (!trigger) return;
	  const preset = ssoPresets[trigger.getAttribute("data-sso-preset")];
	  const form = trigger.closest("form");
	  if (!preset || !form) return;
	  Object.entries(preset).forEach(([field, value]) => {
		const input = form.querySelector('[name="' + field + '"]');
		if (input) input.value = value;
	  });
	});
  });
})();

document.addEventListener("click", (event) => {
 const select = event.target.closest("[data-catalog-select]");
 if (!select) return;
 const members = select.form.querySelectorAll('input[name="member"]:not(:disabled)');
 members.forEach((member, index) => { member.checked = index < 25; });
});

// Three quick taps on the sign-in logo show what the browser reports about
// the screen, so a layout that only goes wrong on one device can be measured
// there instead of guessed at.
(() => {
 let taps = [];
 const inset = (side) => {
  const probe = document.createElement("div");
  probe.className = "layout-report-probe";
  probe.dataset.side = side;
  document.body.append(probe);
  const value = getComputedStyle(probe).paddingLeft;
  probe.remove();
  return value;
 };
 const report = () => {
  const card = document.querySelector(".auth-card")?.getBoundingClientRect();
  const viewport = window.visualViewport;
  return [
   "inner " + innerWidth + "x" + innerHeight,
   "client " + document.documentElement.clientWidth + "x" + document.documentElement.clientHeight,
   "visual " + (viewport ? Math.round(viewport.width) + "x" + Math.round(viewport.height) + " at " + Math.round(viewport.offsetLeft) + "," + Math.round(viewport.offsetTop) : "none"),
   "screen " + screen.width + "x" + screen.height + " @" + devicePixelRatio + "x " + (screen.orientation?.type || ""),
   "insets t " + inset("top") + " r " + inset("right") + " b " + inset("bottom") + " l " + inset("left"),
   "standalone " + matchMedia("(display-mode: standalone)").matches + " / " + navigator.standalone,
   "card " + (card ? Math.round(card.left) + "-" + Math.round(card.right) + " centre " + Math.round((card.left + card.right) / 2) : "none"),
   navigator.userAgent,
  ].join("\n");
 };
 // pointerup, not click: iOS doesn't send a tap on plain text up to a
 // listener on the document.
 document.addEventListener("pointerup", (event) => {
  if (!event.target.closest(".auth-brand")) return;
  const now = Date.now();
  taps = taps.filter((time) => now - time < 1000).concat(now);
  if (taps.length < 3) return;
  taps = [];
  const existing = document.querySelector("[data-layout-report]");
  if (existing) { existing.remove(); return; }
  const panel = document.createElement("pre");
  panel.dataset.layoutReport = "";
  panel.className = "layout-report";
  panel.textContent = report();
  document.body.append(panel);
 });
})();
