// Classes, inheritance, objects on the heap, std::string and std::vector members.
#include <cstdio>
#include <string>
#include <vector>
#define NI __declspec(noinline)

volatile int g_sink;

class Shape {
public:
	NI Shape(const char *n) : name(n), id(++count) {}
	virtual ~Shape() { g_sink++; }
	virtual double area() const = 0;
	virtual void describe() const { printf("%s #%d %f\n", name.c_str(), id, area()); }
	NI void rename(const std::string &n) { name = n; }
	std::string name;
	int id;
	static int count;
};
int Shape::count;

class Circle : public Shape {
public:
	NI Circle(double r) : Shape("circle"), radius(r) {}
	double area() const override { return 3.14159 * radius * radius; }
	double radius;
};

class Rect : public Shape {
public:
	NI Rect(double w, double h) : Shape("rect"), width(w), height(h) {}
	double area() const override { return width * height; }
	void describe() const override { printf("rect %fx%f\n", width, height); }
	double width, height;
};

class Logger {
public:
	virtual ~Logger() {}
	virtual void log(const char *s) { puts(s); lines++; }
	int lines = 0;
};

class Canvas : public Rect, public Logger {       // second vtable inside the object
public:
	NI Canvas() : Rect(10, 20) {}
	~Canvas() override { for (Shape *s : shapes) delete s; }
	NI void add(Shape *s) { shapes.push_back(s); log(s->name.c_str()); }
	NI double total() const { double t = 0; for (Shape *s : shapes) t += s->area(); return t; }
	void log(const char *s) override { Logger::log(s); g_sink = (int)shapes.size(); }
	std::vector<Shape *> shapes;
	std::vector<int> marks;
};

NI Shape *make(int kind, double a) {
	if (kind == 0) return new Circle(a);
	return new Rect(a, a + 1);
}
NI void mark(Canvas *c, int v) { c->marks.push_back(v); }
NI int sum(const std::vector<int> &v) { int t = 0; for (int x : v) t += x; return t; }

int main(int argc, char **argv) {
	Canvas *c = new Canvas;
	for (int i = 0; i < argc + 2; i++) { c->add(make(i & 1, i)); mark(c, i); }
	c->rename(std::string(argv[0]) + "!");
	c->describe();
	printf("%f %d\n", c->total(), sum(c->marks));
	delete c;
	return 0;
}
