package cron

import (
	"fmt"
	"sync"
	"time"
)

type Scheduler struct {
	mu       sync.Mutex
	location *time.Location
	jobs     map[*Job]struct{}
	wake     chan struct{}
	stop     chan struct{}
	done     chan struct{}
	running  bool
	stopped  bool
}

type Job struct {
	schedule Schedule
	task     func()
	nextRun  time.Time
}

func NewScheduler(location *time.Location) *Scheduler {
	if location == nil {
		location = time.UTC
	}
	return &Scheduler{
		location: location,
		jobs:     make(map[*Job]struct{}),
		wake:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
}

func (s *Scheduler) Add(expression string, task func()) (*Job, error) {
	if task == nil {
		return nil, fmt.Errorf("cron task is required")
	}
	schedule, err := NewParser(Minute | Hour | Dom | Month | Dow).Parse(expression)
	if err != nil {
		return nil, err
	}
	now := time.Now().In(s.location)
	job := &Job{
		schedule: schedule,
		task:     task,
		nextRun:  schedule.Next(now),
	}

	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil, fmt.Errorf("cron scheduler is stopped")
	}
	s.jobs[job] = struct{}{}
	s.mu.Unlock()
	s.signal()
	return job, nil
}

func (s *Scheduler) Remove(job *Job) bool {
	s.mu.Lock()
	_, exists := s.jobs[job]
	delete(s.jobs, job)
	s.mu.Unlock()
	return exists
}

func (s *Scheduler) Start() {
	s.mu.Lock()
	if s.running || s.stopped {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.mu.Unlock()

	go s.run()
}

func (s *Scheduler) Stop() {
	s.mu.Lock()
	if !s.running {
		s.stopped = true
		s.mu.Unlock()
		return
	}
	s.running = false
	s.stopped = true
	close(s.stop)
	s.mu.Unlock()
	<-s.done
}

func (s *Scheduler) NextRun() (*Job, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var nextJob *Job
	var nextTime time.Time
	for job := range s.jobs {
		if nextJob == nil || job.nextRun.Before(nextTime) {
			nextJob = job
			nextTime = job.nextRun
		}
	}
	return nextJob, nextTime
}

func (s *Scheduler) run() {
	defer close(s.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.runPending()
		case <-s.wake:
			s.runPending()
		case <-s.stop:
			return
		}
	}
}

func (s *Scheduler) runPending() {
	now := time.Now().In(s.location)
	var due []*Job

	s.mu.Lock()
	for job := range s.jobs {
		if job.nextRun.IsZero() || job.nextRun.After(now) {
			continue
		}
		due = append(due, job)
		job.nextRun = job.schedule.Next(now)
	}
	s.mu.Unlock()

	for _, job := range due {
		job.task()
	}
}

func (s *Scheduler) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
