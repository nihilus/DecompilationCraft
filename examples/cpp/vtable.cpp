// Small self-contained C++ example: abstract base, vtables, typeid, dynamic_cast.
#include <cmath>
#include <cstring>
#include <iostream>
#include <typeinfo>

class Shape {
  public:
    virtual ~Shape() = default;
    virtual double area() const = 0;
    virtual const char *name() const = 0;
};

class Circle : public Shape {
    double radius_;

  public:
    explicit Circle(double radius) : radius_(radius) {}
    double area() const override { return 3.141592653589793 * radius_ * radius_; }
    const char *name() const override { return "Circle"; }
    double radius() const { return radius_; }
};

class Rectangle : public Shape {
    double width_;
    double height_;

  public:
    Rectangle(double width, double height) : width_(width), height_(height) {}
    double area() const override { return width_ * height_; }
    const char *name() const override { return "Rectangle"; }
    double width() const { return width_; }
    double height() const { return height_; }
};

int main() {
    Circle circle(2.0);
    Rectangle rectangle(3.0, 4.0);

    Shape *shapes[] = {&circle, &rectangle};
    for (Shape *shape : shapes) {
        std::cout << shape->name() << ": area=" << shape->area() << ", typeid=" << typeid(*shape).name()
                  << "\n";
    }

    std::cout << "typeid(circle) == typeid(Circle): " << (typeid(circle) == typeid(Circle)) << "\n";
    std::cout << "typeid(*shapes[1]) == typeid(Rectangle): " << (typeid(*shapes[1]) == typeid(Rectangle))
              << "\n";

    Circle *as_circle = dynamic_cast<Circle *>(shapes[0]);
    if (as_circle != nullptr) {
        std::cout << "dynamic_cast to Circle: radius=" << as_circle->radius() << "\n";
    }

    Rectangle *as_rectangle = dynamic_cast<Rectangle *>(shapes[1]);
    if (as_rectangle != nullptr) {
        std::cout << "dynamic_cast to Rectangle: width=" << as_rectangle->width()
                  << ", height=" << as_rectangle->height() << "\n";
    }

    Circle *wrong = dynamic_cast<Circle *>(shapes[1]);
    std::cout << "dynamic_cast Rectangle to Circle: " << (wrong == nullptr ? "null" : "non-null") << "\n";

    const double expected_circle_area = 3.141592653589793 * 2.0 * 2.0;
    if (std::strcmp(circle.name(), "Circle") != 0 || std::strcmp(rectangle.name(), "Rectangle") != 0 ||
        std::fabs(circle.area() - expected_circle_area) > 1e-9 || rectangle.area() != 12.0 ||
        as_circle == nullptr || as_rectangle == nullptr || wrong != nullptr ||
        typeid(*shapes[0]) != typeid(Circle) || typeid(*shapes[1]) != typeid(Rectangle)) {
        return 1;
    }
    return 0;
}
