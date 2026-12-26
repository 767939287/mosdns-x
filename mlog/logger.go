/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package mlog

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

type LogConfig struct {
	// Level, See also zapcore.ParseLevel.
	Level string `yaml:"level"`

	// File that logger will be writen into.
	// Default is stderr.
	File string `yaml:"file"`

	// Production enables json output.
	Production bool `yaml:"production"`

	// OmitTime omits the time in log.
	OmitTime bool `yaml:"omit_time"`

	// Overwrite truncates the log file on startup instead of appending.
	Overwrite bool `yaml:"overwrite"`

	// parsed level
	lvl zapcore.Level
}

var (
	stderr = zapcore.Lock(os.Stderr)

	lvl = zap.NewAtomicLevelAt(zap.InfoLevel)
	l   = newLogger(zapcore.NewConsoleEncoder, defaultEncoderConfig(), lvl, stderr)
	s   = l.Sugar()
)

func NewLogger(lc *LogConfig) (*zap.Logger, error) {
	lvl, err := zapcore.ParseLevel(lc.Level)
	if err != nil {
		return nil, fmt.Errorf("invalid log level: %w", err)
	}
	lc.lvl = lvl

	return newLoggerFromCfg(lc)
}

func newLoggerFromCfg(lc *LogConfig) (*zap.Logger, error) {
	var out zapcore.WriteSyncer
	if lf := lc.File; len(lf) > 0 {
		f, err := openLogFile(lf, lc.Overwrite)
		if err != nil {
			return nil, fmt.Errorf("open log file: %w", err)
		}
		out = zapcore.Lock(f)
	} else {
		out = stderr
	}

	ec := defaultEncoderConfig()
	if lc.OmitTime {
		ec.TimeKey = ""
	}

	if lc.Production {
		return newLogger(zapcore.NewJSONEncoder, ec, lc.lvl, out), nil
	}
	return newLogger(zapcore.NewConsoleEncoder, ec, lc.lvl, out), nil
}

func openLogFile(lf string, overwrite bool) (zapcore.WriteSyncer, error) {
	if !overwrite {
		f, _, err := zap.Open(lf)
		return f, err
	}
	path, ok := overwritePath(lf)
	if !ok {
		f, _, err := zap.Open(lf)
		return f, err
	}
	if fi, err := os.Stat(path); err == nil && !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("log file %q is not a regular file (mode %s)", lf, fi.Mode())
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o666)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("log file %q is not a regular file (mode %s)", lf, fi.Mode())
	}
	if err := f.Truncate(0); err != nil {
		_ = f.Close()
		return nil, err
	}
	return zapcore.AddSync(f), nil
}

func overwritePath(lf string) (string, bool) {
	if lf == "stdout" || lf == "stderr" {
		return "", false
	}
	if filepath.IsAbs(lf) {
		return lf, true
	}
	u, err := url.Parse(lf)
	if err != nil {
		return "", false
	}
	if u.Scheme == "" {
		return lf, true
	}
	if u.Scheme != "file" {
		return "", false
	}
	if u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Port() != "" {
		return "", false
	}
	if hn := u.Hostname(); hn != "" && hn != "localhost" {
		return "", false
	}
	return u.Path, true
}

func newLogger(
	encoderFactory func(config zapcore.EncoderConfig) zapcore.Encoder,
	encoderCfg zapcore.EncoderConfig,
	lvl zapcore.LevelEnabler,
	out zapcore.WriteSyncer,
) *zap.Logger {
	core := zapcore.NewCore(encoderFactory(encoderCfg), out, lvl)
	return zap.New(core)
}

func L() *zap.Logger {
	return l
}

func SetLevel(l zapcore.Level) {
	lvl.SetLevel(l)
}

func S() *zap.SugaredLogger {
	return s
}
func defaultEncoderConfig() zapcore.EncoderConfig {
	return zapcore.EncoderConfig{
		TimeKey:        "time",
		MessageKey:     "msg",
		LevelKey:       "level",
		NameKey:        "logger",
		CallerKey:      "caller",
		EncodeLevel:    zapcore.LowercaseLevelEncoder,
		EncodeTime:     zapcore.ISO8601TimeEncoder,
		EncodeDuration: zapcore.StringDurationEncoder,
		EncodeCaller:   zapcore.ShortCallerEncoder,
	}
}
