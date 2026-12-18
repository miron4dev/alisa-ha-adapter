package integration

import "context"

func (p *project) rejected(ctx context.Context) error {
	if err := p.configCLI(ctx, "serve", "adapter", 1, "offline recovery"); err != nil {
		return err
	}
	return p.runner(ctx, "silent")
}

func (p *project) recover(ctx context.Context) error {
	if err := p.configCLI(ctx, "recover", "adapter", 0, "Verified fresh unlinked storage."); err != nil {
		return err
	}
	return p.runner(ctx, "silent")
}

func (p *project) startReady(ctx context.Context) error {
	if err := p.runner(ctx, "begin-adapter"); err != nil {
		return err
	}
	if err := p.serve(ctx, "adapter"); err != nil {
		return err
	}
	return p.ready(ctx)
}

func (p *project) finish(ctx context.Context, crash bool) error {
	if _, err := p.stop(ctx, crash); err != nil {
		return err
	}
	return p.runner(ctx, "end-adapter")
}

func storage(ctx context.Context, p *project) error {
	if err := p.rejected(ctx); err != nil {
		return err
	}
	if err := p.init(ctx); err != nil {
		return err
	}
	if err := p.configCLI(ctx, "init", "adapter", 1, "two empty storage directories"); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, "cp /state/state.json /offline/backup"); err != nil {
		return err
	}
	p.env = append(p.env, "TEST_STATE_MODE=ro")
	if err := p.rejected(ctx); err != nil {
		return err
	}
	p.env = p.env[:len(p.env)-1]
	if err := p.startReady(ctx); err != nil {
		return err
	}
	for _, cmd := range []string{"serve", "recover"} {
		if err := p.configCLI(ctx, cmd, "adapter", 1, "locked by another writer"); err != nil {
			return err
		}
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	// A clean restart accepts the same installation. Compare the exact state
	// and digest before and after SIGKILL, without exporting either file.
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, "cp /state/state.json /offline/live && cp /installation/installation.json /offline/running"); err != nil {
		return err
	}
	if err := p.finish(ctx, true); err != nil {
		return err
	}
	const intact = `cmp /offline/live /state/state.json && cmp /offline/running /installation/installation.json &&
 grep -q '"marker":"running"' /installation/installation.json &&
 grep -q "$(sha256sum /state/state.json | cut -d' ' -f1)" /installation/installation.json`
	for range 2 {
		if err := p.rejected(ctx); err != nil {
			return err
		}
		if err := p.offline(ctx, nil, intact); err != nil {
			return err
		}
	}
	if err := p.command(ctx, []byte("no\n"), 1, []string{"Recovery cancelled."}, "recover", "--config", configDir+"adapter.yaml"); err != nil {
		return err
	}
	if err := p.rejected(ctx); err != nil {
		return err
	}
	if err := p.recover(ctx); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, `! cmp -s /offline/backup /state/state.json && grep -q '"marker":"clean"' /installation/installation.json`); err != nil {
		return err
	}
	// Restore an earlier state without its independent installation record.
	for _, fault := range []string{
		"cp /offline/backup /state/state.json",
		"mv /state/state.json /offline/missing-state",
		"printf 'mir38-corrupt' > /state/state.json",
		"mv /installation/installation.json /offline/missing-record",
		"printf 'mir38-corrupt' > /installation/installation.json",
	} {
		if err := p.offline(ctx, nil, fault); err != nil {
			return err
		}
		if err := p.rejected(ctx); err != nil {
			return err
		}
		if err := p.recover(ctx); err != nil {
			return err
		}
	}
	// Exercise a rollback within the same installation, after HA
	// metadata has narrowed the persisted thermostat approval.
	if err := p.offline(ctx, nil, "cp /state/state.json /offline/previous"); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	if err := p.finish(ctx, false); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, "! cmp -s /offline/previous /state/state.json && cp /offline/previous /state/state.json"); err != nil {
		return err
	}
	if err := p.rejected(ctx); err != nil {
		return err
	}
	if err := p.recover(ctx); err != nil {
		return err
	}
	if err := p.startReady(ctx); err != nil {
		return err
	}
	return p.finish(ctx, false)
}
