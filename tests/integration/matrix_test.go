package integration

import (
	"context"
	"strings"
)

// Each stage has its own HA script. Only deliberate restart tests share the
// installation and the bearer. Audit the journals before replacing any script.
func (p *project) matrixStage(ctx context.Context, config, stage string) error {
	if err := p.runner(ctx, "matrix-begin-"+stage); err != nil {
		return err
	}
	if err := p.serve(ctx, config); err != nil {
		return err
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	var pin string
	if !p.linked {
		var err error
		pin, err = p.runWithPIN(ctx, "matrix-link")
		if err != nil {
			return err
		}
		p.linked = true
	}
	if err := p.runner(ctx, "matrix-"+stage); err != nil {
		return err
	}
	logs, err := p.stop(ctx, false)
	if err != nil || checkNoAuthLeaks(logs, pin) != nil {
		return errMismatch
	}
	switch stage {
	case "single", "added", "approved", "removed":
		if !strings.Contains(logs, `"msg":"discovery_changed"`) {
			return errMismatch
		}
	case "replaced", "unchanged":
		if strings.Contains(logs, `"msg":"discovery_changed"`) {
			return errMismatch
		}
	}
	return p.runner(ctx, "matrix-end-"+stage)
}

func mappings(ctx context.Context, p *project) error {
	files, err := discoveryConfigs()
	if err != nil {
		return err
	}
	files["independent"] = strings.Replace(files["studio"], "    step: 0.5\n", "", 1)
	files["single"], _, _ = strings.Cut(files["independent"], "  - id: studio-air")
	files["added"] = files["single"] + "  - {id: living-heat, type: thermostat, name: Heating, room: Living room, entity: climate.living_room, min: 16, max: 24}\n"
	files["replaced"] = strings.Replace(files["added"], "climate.zone_7", "climate.zone_8", 1)
	files["approved"] = strings.Replace(files["replaced"], "max: 23", "max: 24", 1)
	files["unchanged"] = files["approved"]
	files["removed"], _, _ = strings.Cut(files["approved"], "  - {id: living-heat")
	// The household golden JSON is 985 bytes. Reserve 256 escaped bytes
	// for the request ID and 16 bytes for each of the three range numbers.
	const worst = 985 - len("example-42") + 256 - len("16240.5") + 3*16
	files["exact"] = strings.Replace(files["household"], "Room climate", "Room climate"+strings.Repeat("x", 5000-worst), 1)
	files["over"] = strings.Replace(files["exact"], "Room climate", "Room climatex", 1)
	if err := p.install(ctx, files); err != nil {
		return err
	}
	if err := p.init(ctx); err != nil {
		return err
	}
	if err := p.configCLI(ctx, "check", "over", 1, "discovery response could exceed 5000 bytes"); err != nil {
		return err
	}
	if err := p.runner(ctx, "silent"); err != nil {
		return err
	}
	if err := p.runner(ctx, "check-household"); err != nil {
		return err
	}
	if err := p.configCLI(ctx, "check", "exact", 0); err != nil {
		return err
	}
	if err := p.runner(ctx, "checked-household"); err != nil {
		return err
	}
	for _, stage := range []string{"independent", "single", "added", "replaced", "approved", "unchanged", "removed"} {
		if err := p.runner(ctx, "check-"+stage); err != nil {
			return err
		}
		if err := p.configCLI(ctx, "check", stage, 0); err != nil {
			return err
		}
		if err := p.runner(ctx, "checked-"+stage); err != nil {
			return err
		}
		if err := p.matrixStage(ctx, stage, stage); err != nil {
			return err
		}
	}
	return nil
}

func householdStages(stages ...string) scenario {
	return func(ctx context.Context, p *project) error {
		files, err := discoveryConfigs()
		if err != nil {
			return err
		}
		if err := p.install(ctx, files); err != nil {
			return err
		}
		if err := p.init(ctx); err != nil {
			return err
		}
		for _, stage := range stages {
			if strings.HasPrefix(stage, "store-") {
				if err := p.offlineStore(ctx, strings.TrimPrefix(stage, "store-")); err != nil {
					return err
				}
				continue
			}
			if err := p.matrixStage(ctx, "household", stage); err != nil {
				return err
			}
		}
		return nil
	}
}
