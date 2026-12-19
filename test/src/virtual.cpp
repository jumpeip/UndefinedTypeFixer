// Virtual inheritance, clone functions, an abstract interface, a class only built by unused code.
#include <cstdio>
#include <cstdlib>
#define NI __declspec(noinline)

class Device {
public:
	NI Device(int n) : number(n) {}
	virtual ~Device() { printf("close %d\n", number); }
	virtual Device *clone() const = 0;
	virtual int speed() const { return number * 3; }
	int number;
};

class Input : public virtual Device {
public:
	NI Input(int n, double r) : Device(n), rate(r) {}
	~Input() override { puts("input gone"); }
	Device *clone() const override { return new Input(*this); }
	virtual int read() { return (int)(rate * number); }
	double rate;
};

class Output : public virtual Device {
public:
	NI Output(int n, short l) : Device(n), level(l) {}
	Device *clone() const override { return new Output(*this); }
	virtual int write(int v) { level = (short)v; return level + number; }
	short level;
};

class Duplex : public Input, public Output {
public:
	NI Duplex(int n) : Device(n), Input(n, 1.5), Output(n, 7), mode(n ^ 5) {}
	~Duplex() override { printf("duplex gone %d\n", mode); }
	Device *clone() const override { return new Duplex(*this); }
	int read() override { return Input::read() + mode; }
	int mode;
};

class Plain {
public:
	virtual ~Plain() {}
	virtual Plain *clone() const { return new Plain(*this); }
	virtual void set(long long v) { value = v; }
	long long value = 1;
};

class Fancy : public Plain {
public:
	NI Fancy(const char *t) : title(t) {}
	Plain *clone() const override { return new Fancy(*this); }
	void set(long long v) override { value = v * 2; puts(title); }
	const char *title;
};

NI Device *open_device(int kind) {
	if (kind == 1) return new Input(kind, 2.5);
	if (kind == 2) return new Output(kind, 3);
	return new Duplex(kind);
}
NI int use(Device *d) { Device *c = d->clone(); int s = c->speed(); delete c; return s; }

int main(int argc, char **argv) {
	int total = 0;
	for (int i = 1; i < argc + 3; i++) {
		Device *d = open_device(i);
		total += use(d);
		if (auto *x = dynamic_cast<Duplex *>(d)) total += x->read() + x->write(i);
		delete d;
	}
	Plain *p = argc > 1 ? new Fancy(argv[1]) : new Plain;
	p->set(total);
	Plain *q = p->clone();
	printf("%d %lld\n", total, q->value);
	delete p; delete q;
	return 0;
}
